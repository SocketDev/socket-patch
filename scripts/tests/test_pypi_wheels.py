"""The PyPI distribution: scripts/build-pypi-wheels.py (one wheel per
platform around that platform's release binary) and the launcher those
wheels install (pypi/socket-patch/socket_patch)."""

import base64
import contextlib
import hashlib
import importlib.util
import io
import os
import re
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PYPI_DIR = ROOT / "pypi" / "socket-patch"
BUILDER = ROOT / "scripts" / "build-pypi-wheels.py"
GLIBC_GATE = ROOT / "scripts" / "check-glibc-floor.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wheels = load("build_pypi_wheels", BUILDER)
launcher = load("socket_patch_launcher", PYPI_DIR / "socket_patch" / "__init__.py")

# The builder runs on a copy of the package at this version, so the tests
# pass whatever version the checkout carries (main is at an rc at times).
VERSION = "9.9.9"


def copy_project(dest, version=VERSION):
    (dest / "socket_patch").mkdir(parents=True)
    (dest / "socket_patch" / "__init__.py").write_bytes((PYPI_DIR / "socket_patch" / "__init__.py").read_bytes())
    text, n = re.subn(r'(?m)^version = "[^"]*"$', f'version = "{version}"',
                      (PYPI_DIR / "pyproject.toml").read_text())
    assert n == 1
    (dest / "pyproject.toml").write_text(text)


def elf(requirements, wide=True, little=True):
    """A minimal ELF file whose only content is a `.gnu.version_r` section
    naming `requirements`: [(library, [(version name, flags), ...]), ...]."""
    end = "<" if little else ">"
    strings = b"\0"
    offsets = {}

    def intern(text):
        nonlocal strings
        if text not in offsets:
            offsets[text] = len(strings)
            strings += text.encode() + b"\0"
        return offsets[text]

    verneed = b""
    for i, (library, versions) in enumerate(requirements):
        last = i == len(requirements) - 1
        size = 16 + 16 * len(versions)
        verneed += struct.pack(end + "HHIII", 1, len(versions), intern(library), 16, 0 if last else size)
        for j, (name, flags) in enumerate(versions):
            verneed += struct.pack(end + "IHHII", 0, flags, 2 + j, intern(name),
                                   0 if j == len(versions) - 1 else 16)

    header_size, entry_size = (64, 64) if wide else (52, 40)
    verneed_at = header_size
    strings_at = verneed_at + len(verneed)
    sections_at = strings_at + len(strings)

    def section(kind, offset, size, link=0, info=0):
        if wide:
            return struct.pack(end + "IIQQQQIIQQ", 0, kind, 0, 0, offset, size, link, info, 0, 0)
        return struct.pack(end + "IIIIIIIIII", 0, kind, 0, 0, offset, size, link, info, 0, 0)

    table = (section(0, 0, 0)
             + section(0x6FFFFFFE, verneed_at, len(verneed), link=2, info=len(requirements))
             + section(3, strings_at, len(strings)))
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if little else 2, 1]) + b"\0" * 9
    if wide:
        header = ident + struct.pack(end + "HHIQQQIHHHHHH", 3, 62, 1, 0, 0, sections_at, 0,
                                     header_size, 0, 0, entry_size, 3, 0)
    else:
        header = ident + struct.pack(end + "HHIIIIIHHHHHH", 3, 3, 1, 0, 0, sections_at, 0,
                                     header_size, 0, 0, entry_size, 3, 0)
    assert len(header) == header_size
    return header + verneed + strings + table


GLIBC_2_17 = elf([("libc.so.6", [("GLIBC_2.2.5", 0), ("GLIBC_2.17", 0)]), ("libm.so.6", [("GLIBC_2.2.5", 0)])])
GLIBC_2_18 = elf([("libgcc_s.so.1", [("GCC_3.0", 0), ("GCC_4.2.0", 0)]),
                  ("libc.so.6", [("GLIBC_2.18", 0), ("GLIBC_2.3.4", 0), ("GLIBC_2.17", 0)])])


class GlibcRequirementTests(unittest.TestCase):
    def test_the_newest_required_version_is_found_across_libraries(self):
        self.assertEqual(wheels.glibc_requirement(GLIBC_2_17), (2, 17))
        self.assertEqual(wheels.glibc_requirement(GLIBC_2_18), (2, 18))
        # Compared as numbers: 2.9 is older than 2.18.
        self.assertEqual(wheels.glibc_requirement(
            elf([("libc.so.6", [("GLIBC_2.9", 0), ("GLIBC_2.18", 0)])])), (2, 18))

    def test_32_bit_and_big_endian_files_read_the_same(self):
        requirements = [("libc.so.6", [("GLIBC_2.4", 0), ("GLIBC_2.28", 0)])]
        for wide in (True, False):
            for little in (True, False):
                self.assertEqual(wheels.glibc_requirement(elf(requirements, wide, little)), (2, 28),
                                 (wide, little))

    def test_a_weak_requirement_counts_and_other_libraries_versions_do_not(self):
        # glibc 2.17 fails to bind a symbol whose version it lacks even when
        # the linker flagged the requirement weak (0x2).
        weak = elf([("libc.so.6", [("GLIBC_2.17", 0), ("GLIBC_2.18", 0x2)]),
                    ("libstdc++.so.6", [("GLIBCXX_3.4.30", 0)])])
        self.assertEqual(wheels.glibc_requirement(weak), (2, 18))

    def test_a_binary_with_no_version_requirements_has_none(self):
        self.assertIsNone(wheels.glibc_requirement(elf([])))
        self.assertIsNone(wheels.glibc_requirement(elf([("libfoo.so", [("FOO_1.0", 0)])])))

    def test_a_file_that_is_not_elf_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not an ELF binary"):
            wheels.glibc_requirement(b"MZ\x90\0" + b"\0" * 64)

    def test_a_cut_off_elf_file_is_refused(self):
        for length in (7, 40, len(GLIBC_2_18) - 20):
            with self.assertRaisesRegex(ValueError, "truncated or malformed ELF"):
                wheels.glibc_requirement(GLIBC_2_18[:length])

    def test_a_glibc_requirement_that_is_no_version_number_is_refused(self):
        # glibc before 2.36 refuses a binary that names GLIBC_ABI_DT_RELR.
        relr = elf([("libc.so.6", [("GLIBC_2.17", 0), ("GLIBC_ABI_DT_RELR", 0)])])
        with self.assertRaisesRegex(ValueError, "GLIBC_ABI_DT_RELR is not a version number"):
            wheels.glibc_requirement(relr)
        with self.assertRaisesRegex(ValueError, "GLIBC_PRIVATE is not a version number"):
            wheels.manylinux_tag(elf([("libc.so.6", [("GLIBC_PRIVATE", 0)])]), "x86_64")

    def test_the_tag_names_the_required_glibc_and_never_one_below_the_floor(self):
        self.assertEqual(wheels.manylinux_tag(GLIBC_2_18, "x86_64"), "manylinux_2_18_x86_64")
        # At the floor the wheel also carries the alias an old pip knows.
        self.assertEqual(wheels.manylinux_tag(GLIBC_2_17, "aarch64"),
                         "manylinux_2_17_aarch64.manylinux2014_aarch64")
        older = elf([("libc.so.6", [("GLIBC_2.4", 0)])])
        self.assertEqual(wheels.manylinux_tag(older, "armv7l"),
                         "manylinux_2_17_armv7l.manylinux2014_armv7l")
        with self.assertRaisesRegex(ValueError, "names no glibc version"):
            wheels.manylinux_tag(elf([]), "i686")


class GlibcFloorGateTests(unittest.TestCase):
    """scripts/check-glibc-floor.py, which the release build runs on each
    glibc binary before anything is tagged."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def binary(self, name, body):
        path = Path(self.tmp.name) / name
        path.write_bytes(body)
        return str(path)

    def gate(self, *paths):
        return subprocess.run([sys.executable, "-B", str(GLIBC_GATE), *paths], capture_output=True, text=True)

    def test_a_binary_that_starts_on_the_floor_passes(self):
        older = elf([("libc.so.6", [("GLIBC_2.4", 0)])], wide=False)
        proc = self.gate(self.binary("at-floor", GLIBC_2_17), self.binary("older", older))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("at-floor: needs glibc 2.17", proc.stdout)
        self.assertIn("older: needs glibc 2.4", proc.stdout)

    def test_a_binary_that_needs_a_newer_glibc_fails(self):
        # 5.2.0's case, and the same requirement flagged weak.
        weak = elf([("libc.so.6", [("GLIBC_2.17", 0), ("GLIBC_2.18", 0x2)])])
        for body in (GLIBC_2_18, weak):
            proc = self.gate(self.binary("newer", body))
            self.assertEqual(proc.returncode, 1)
            self.assertIn("newer: needs glibc 2.18, and must start on glibc 2.17", proc.stderr)

    def test_every_binary_is_checked_and_one_failure_fails_the_run(self):
        proc = self.gate(self.binary("cut-off", GLIBC_2_17[:7]),
                         self.binary("good", GLIBC_2_17), self.binary("bad", GLIBC_2_18),
                         self.binary("worse", elf([("libc.so.6", [("GLIBC_2.34", 0)])])))
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("good: needs glibc 2.17", proc.stdout)
        self.assertIn("bad: needs glibc 2.18", proc.stderr)
        self.assertIn("worse: needs glibc 2.34", proc.stderr)

    def test_a_file_that_is_no_glibc_binary_fails(self):
        cases = [
            (self.binary("static", elf([])), "names no glibc version"),
            (self.binary("windows.exe", b"MZ\x90\0" + b"\0" * 64), "not an ELF binary"),
            (self.binary("cut-off", GLIBC_2_17[:7]), "truncated or malformed ELF"),
            (self.binary("relr", elf([("libc.so.6", [("GLIBC_2.17", 0), ("GLIBC_ABI_DT_RELR", 0)])])),
             "GLIBC_ABI_DT_RELR is not a version number"),
            (str(Path(self.tmp.name) / "absent"), "No such file"),
        ]
        for path, problem in cases:
            proc = self.gate(path)
            self.assertEqual(proc.returncode, 1, path)
            self.assertIn(problem, proc.stderr)

    def test_the_release_build_runs_the_gate_on_every_glibc_target(self):
        release = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        step = re.search(
            r"- name: Check the glibc floor\n\s+if: (.+)\n(?:\s+#.*\n)*"
            r"\s+run: python3 scripts/check-glibc-floor\.py target/\$\{\{ matrix\.target \}\}/release/socket-patch\n",
            release)
        self.assertIsNotNone(step, "release.yml has no glibc floor step")
        suffixes = tuple(re.findall(r"endsWith\(matrix\.target, '([^']+)'\)", step.group(1)))
        for target, info in wheels.TARGETS.items():
            self.assertEqual(target.endswith(suffixes), "manylinux_arch" in info, target)
        # The step sits in the build job, which the tag job waits for.
        self.assertLess(release.index("Check the glibc floor"), release.index("\n  tag:\n"))

    def test_no_binary_named_is_a_usage_error(self):
        proc = self.gate()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage: check-glibc-floor.py", proc.stderr)


def release_archives(directory, skip=()):
    """Stand-ins for a release's archives: one per target, each holding a
    binary that says which target it is."""
    for target, info in wheels.TARGETS.items():
        if target in skip:
            continue
        body = (GLIBC_2_18 if "manylinux_arch" in info else b"") + f"binary of {target}\n".encode()
        path = Path(directory) / f"socket-patch-{target}.{info['archive_ext']}"
        if info["archive_ext"] == "zip":
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr(info["binary_name"], body)
        else:
            with tarfile.open(path, "w:gz") as tf:
                member = tarfile.TarInfo(info["binary_name"])
                member.size = len(body)
                member.mode = 0o755
                tf.addfile(member, io.BytesIO(body))


def run_builder(*args):
    return subprocess.run([sys.executable, "-B", str(BUILDER), *args], capture_output=True, text=True)


class WheelBuilderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.artifacts = Path(self.tmp.name) / "artifacts"
        self.dist = Path(self.tmp.name) / "dist"
        self.artifacts.mkdir()
        self.project = Path(self.tmp.name) / "project"
        copy_project(self.project)

    def build(self, *extra, version=VERSION):
        return run_builder("--version", version, "--artifacts", str(self.artifacts),
                           "--dist", str(self.dist), "--pyproject-dir", str(self.project), *extra)

    def test_every_release_target_but_android_gets_a_wheel(self):
        release = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        built = set(re.findall(r"^\s+- target: (\S+)$", release, re.M))
        self.assertEqual(len(built), 14)
        # Android has no wheel platform tag.
        self.assertEqual(set(wheels.TARGETS), built - {"aarch64-linux-android"})

    def test_one_wheel_per_target_with_the_expected_platform_tags(self):
        release_archives(self.artifacts)
        proc = self.build()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        tags = sorted(re.fullmatch(rf"socket_patch-{re.escape(VERSION)}-py3-none-(.+)\.whl", p.name).group(1)
                      for p in self.dist.iterdir())
        self.assertEqual(tags, sorted([
            "macosx_11_0_arm64", "macosx_10_12_x86_64",
            "manylinux_2_18_x86_64", "manylinux_2_18_aarch64", "manylinux_2_18_armv7l", "manylinux_2_18_i686",
            "musllinux_1_1_x86_64", "musllinux_1_1_aarch64", "musllinux_1_1_armv7l", "musllinux_1_1_i686",
            "win_amd64", "win32", "win_arm64",
        ]))

    def test_a_wheel_holds_the_launcher_its_binary_and_consistent_metadata(self):
        release_archives(self.artifacts)
        self.assertEqual(self.build().returncode, 0)
        cases = {"manylinux_2_18_x86_64": ("x86_64-unknown-linux-gnu", "socket-patch"),
                 "win_amd64": ("x86_64-pc-windows-msvc", "socket-patch.exe")}
        for tag, (target, binary) in cases.items():
            with zipfile.ZipFile(self.dist / f"socket_patch-{VERSION}-py3-none-{tag}.whl") as zf:
                info = f"socket_patch-{VERSION}.dist-info"
                self.assertEqual(sorted(zf.namelist()), sorted([
                    "socket_patch/__init__.py", f"socket_patch/bin/{binary}",
                    f"{info}/METADATA", f"{info}/WHEEL", f"{info}/entry_points.txt", f"{info}/RECORD"]))
                self.assertEqual(zf.read("socket_patch/__init__.py"),
                                 (PYPI_DIR / "socket_patch" / "__init__.py").read_bytes())
                self.assertTrue(zf.read(f"socket_patch/bin/{binary}").endswith(f"binary of {target}\n".encode()))
                # pip keeps the execute bits only for a member whose mode
                # says "regular file"; without them it installs 0644.
                mode = zf.getinfo(f"socket_patch/bin/{binary}").external_attr >> 16
                self.assertTrue(stat.S_ISREG(mode), oct(mode))
                self.assertEqual(stat.S_IMODE(mode), 0o755)
                for name in zf.namelist():
                    other = zf.getinfo(name).external_attr >> 16
                    self.assertTrue(stat.S_ISREG(other), name)
                    if name != f"socket_patch/bin/{binary}":
                        self.assertEqual(stat.S_IMODE(other), 0o644, name)
                self.assertIn(f"Tag: py3-none-{tag}\n", zf.read(f"{info}/WHEEL").decode())
                self.assertIn("Root-Is-Purelib: false\n", zf.read(f"{info}/WHEEL").decode())
                self.assertEqual(zf.read(f"{info}/entry_points.txt").decode(),
                                 "[console_scripts]\nsocket-patch = socket_patch:main\n")
                # Every file but RECORD itself is listed with its hash and size.
                record = dict(line.split(",", 1) for line in zf.read(f"{info}/RECORD").decode().splitlines())
                self.assertEqual(record.pop(f"{info}/RECORD"), ",")
                self.assertEqual(sorted(record), sorted(set(zf.namelist()) - {f"{info}/RECORD"}))
                for name, entry in record.items():
                    data = zf.read(name)
                    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
                    self.assertEqual(entry, f"sha256={digest},{len(data)}", name)

    def test_metadata_names_the_project_and_depends_on_nothing(self):
        release_archives(self.artifacts)
        (self.project / "README.md").write_text("# socket-patch\n\nThe project's README.\n")
        self.assertEqual(self.build().returncode, 0)
        with zipfile.ZipFile(self.dist / f"socket_patch-{VERSION}-py3-none-win32.whl") as zf:
            metadata = zf.read(f"socket_patch-{VERSION}.dist-info/METADATA").decode()
        self.assertTrue(metadata.startswith(f"Metadata-Version: 2.1\nName: socket-patch\nVersion: {VERSION}\n"))
        self.assertIn("Project-URL: Repository, https://github.com/SocketDev/socket-patch\n", metadata)
        self.assertIn("Classifier: Topic :: Security\n", metadata)
        self.assertIn("Requires-Python: >=3.8\n", metadata)
        # No dependency and no extra: v5 has no install hook package, and a
        # name the wheel asks for is a name someone else can publish.
        self.assertNotIn("Requires-Dist", metadata)
        self.assertNotIn("Provides-Extra", metadata)
        # The README is the long description, after the headers.
        self.assertTrue(metadata.endswith(
            "Description-Content-Type: text/markdown\n\n# socket-patch\n\nThe project's README.\n"))

    def test_a_compressed_tag_set_is_one_tag_line_each(self):
        release_archives(self.artifacts)
        archive = self.artifacts / "socket-patch-aarch64-unknown-linux-gnu.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            member = tarfile.TarInfo("socket-patch")
            member.size = len(GLIBC_2_17)
            tf.addfile(member, io.BytesIO(GLIBC_2_17))
        self.assertEqual(self.build().returncode, 0)
        name = f"socket_patch-{VERSION}-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl"
        with zipfile.ZipFile(self.dist / name) as zf:
            wheel = zf.read(f"socket_patch-{VERSION}.dist-info/WHEEL").decode()
        self.assertIn("Tag: py3-none-manylinux_2_17_aarch64\nTag: py3-none-manylinux2014_aarch64\n", wheel)

    def test_the_same_inputs_give_the_same_bytes(self):
        release_archives(self.artifacts)
        self.assertEqual(self.build().returncode, 0)
        first = {p.name: p.read_bytes() for p in self.dist.iterdir()}
        self.assertEqual(self.build().returncode, 0)
        self.assertEqual({p.name: p.read_bytes() for p in self.dist.iterdir()}, first)

    def test_a_missing_archive_fails_the_build_unless_allowed(self):
        release_archives(self.artifacts, skip=("i686-pc-windows-msvc", "x86_64-apple-darwin"))
        proc = self.build()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("no release archive", proc.stderr)
        self.assertIn("x86_64-apple-darwin, i686-pc-windows-msvc", proc.stderr)
        self.assertFalse(self.dist.exists())
        proc = self.build("--allow-missing")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(list(self.dist.iterdir())), 11)

    def test_a_version_other_than_the_stamped_one_is_refused(self):
        release_archives(self.artifacts)
        proc = self.build(version="0.0.1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("--version 0.0.1 is not the version in", proc.stderr)
        self.assertFalse(self.dist.exists())

    def test_only_the_project_table_names_the_package_and_its_version(self):
        # release.py stamps the version under [project]; a key of the same
        # name in a table above it is not the package's.
        pyproject = self.project / "pyproject.toml"
        pyproject.write_text('[tool.other]\nname = "decoy"\nversion = "0.0.1"\n\n' + pyproject.read_text())
        metadata = wheels.read_pyproject_metadata(self.project)
        self.assertEqual((metadata["name"], metadata["version"]), ("socket-patch", VERSION))
        release_archives(self.artifacts)
        self.assertEqual(self.build().returncode, 0)

    def test_a_version_that_is_not_a_stable_release_is_refused(self):
        release_archives(self.artifacts)
        self.project = Path(self.tmp.name) / "rc"
        copy_project(self.project, "9.0.0-rc.1")
        proc = self.build(version="9.0.0-rc.1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is not a stable X.Y.Z version", proc.stderr)
        self.assertFalse(self.dist.exists())


class PackagingTests(unittest.TestCase):
    def test_the_package_definition_carries_the_workspace_version(self):
        cargo = (ROOT / "Cargo.toml").read_text()
        workspace = re.search(r'^\[workspace\.package\]\nversion = "([^"]+)"', cargo, re.M).group(1)
        self.assertEqual(wheels.read_pyproject_metadata(PYPI_DIR)["version"], workspace)

    def test_the_package_definition_asks_for_no_other_package(self):
        text = (PYPI_DIR / "pyproject.toml").read_text()
        self.assertIsNone(re.search(r"(?m)^\[project\.optional-dependencies\]|^dependencies\s*=", text))
        self.assertNotIn("socket-patch-hook", text)

    def test_the_package_definition_names_no_build_backend(self):
        # Only scripts/build-pypi-wheels.py can build the package: the
        # binary and README.md are not in the source tree.
        text = (PYPI_DIR / "pyproject.toml").read_text()
        self.assertIsNone(re.search(r"(?m)^\[(build-system|tool\.)", text))


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bin_dir = Path(self.tmp.name) / "bin"
        patcher = mock.patch.object(launcher, "_bin_dir", lambda: str(self.bin_dir))
        patcher.start()
        self.addCleanup(patcher.stop)

    def binary(self, name="socket-patch", mode=0o755):
        self.bin_dir.mkdir(exist_ok=True)
        path = self.bin_dir / name
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(mode)
        return str(path)

    def main(self, argv=("list", "--json")):
        stderr = io.StringIO()
        with mock.patch.object(sys, "argv", ["socket-patch", *argv]), contextlib.redirect_stderr(stderr):
            try:
                launcher.main()
            except SystemExit as e:
                return e.code, stderr.getvalue()
        return None, stderr.getvalue()

    def test_posix_becomes_the_binary_with_the_same_arguments(self):
        path = self.binary()
        with mock.patch.object(launcher.os, "name", "posix"), \
                mock.patch.object(launcher.os, "execv") as execv, \
                mock.patch.object(launcher.subprocess, "call", return_value=0) as call:
            self.main()
        execv.assert_called_once_with(path, [path, "list", "--json"])
        # Reached only because the mocked exec returned.
        call.assert_called_once()

    def test_a_failed_exec_is_reported_and_exits_1(self):
        path = self.binary()
        with mock.patch.object(launcher.os, "name", "posix"), \
                mock.patch.object(launcher.os, "execv", side_effect=OSError(8, "Exec format error")):
            code, stderr = self.main()
        self.assertEqual(code, 1)
        self.assertIn(f"Could not run {path}:", stderr)
        self.assertIn("Exec format error", stderr)

    def test_windows_runs_a_child_and_passes_its_exit_code_on(self):
        path = self.binary("socket-patch.exe")
        with mock.patch.object(launcher.os, "name", "nt"), \
                mock.patch.object(launcher.os, "execv") as execv, \
                mock.patch.object(launcher.subprocess, "call", return_value=3) as call:
            code, _ = self.main()
        self.assertEqual(code, 3)
        call.assert_called_once_with([path, "list", "--json"])
        execv.assert_not_called()

    def test_windows_ignores_ctrl_c_while_the_child_runs_and_keeps_its_exit_code(self):
        self.binary("socket-patch.exe")
        before = signal.getsignal(signal.SIGINT)
        during = []

        def child(argv):
            during.append(signal.getsignal(signal.SIGINT))
            return 7

        with mock.patch.object(launcher.os, "name", "nt"), \
                mock.patch.object(launcher.subprocess, "call", side_effect=child):
            code, _ = self.main()
        self.assertEqual(code, 7)
        self.assertEqual(during, [signal.SIG_IGN])
        self.assertIs(signal.getsignal(signal.SIGINT), before)

    def test_windows_restores_the_interrupt_handler_when_the_child_cannot_start(self):
        self.binary("socket-patch.exe")
        before = signal.getsignal(signal.SIGINT)
        with mock.patch.object(launcher.os, "name", "nt"), \
                mock.patch.object(launcher.subprocess, "call", side_effect=OSError(193, "not a valid application")):
            with self.assertRaises(OSError):
                self.main()
        self.assertIs(signal.getsignal(signal.SIGINT), before)

    @unittest.skipUnless(os.name == "posix", "Windows has no execute bit to restore")
    def test_a_binary_that_cannot_be_made_executable_says_so(self):
        path = self.binary(mode=0o644)
        with mock.patch.object(launcher.os, "chmod", side_effect=PermissionError(1, "Operation not permitted")):
            code, stderr = self.main()
        self.assertEqual(code, 1)
        self.assertIn(f"{path} is not executable and could not be made so:", stderr)
        self.assertIn("Operation not permitted", stderr)
        self.assertNotIn("Expected exactly one", stderr)

    def test_a_binary_that_lost_its_execute_bit_gets_it_back(self):
        path = self.binary(mode=0o644)
        self.assertEqual(launcher._resolve_binary(), path)
        if os.name == "posix":
            self.assertTrue(os.access(path, os.X_OK))

    def test_no_binary_two_binaries_and_no_directory_each_exit_1(self):
        code, stderr = self.main()
        self.assertEqual(code, 1)
        self.assertIn("Expected exactly one socket-patch binary", stderr)
        self.assertIn("found 0", stderr)
        self.bin_dir.mkdir()
        self.assertEqual(self.main()[0], 1)
        self.binary("socket-patch-a")
        self.binary("socket-patch-b")
        code, stderr = self.main()
        self.assertEqual(code, 1)
        self.assertIn("found 2", stderr)

    @unittest.skipUnless(os.name == "posix", "runs a shell script as the binary")
    def test_the_real_launcher_returns_the_binarys_exit_status(self):
        package = Path(self.tmp.name) / "socket_patch"
        (package / "bin").mkdir(parents=True)
        (package / "__init__.py").write_bytes((PYPI_DIR / "socket_patch" / "__init__.py").read_bytes())
        script = package / "bin" / "socket-patch"
        script.write_text('#!/bin/sh\necho "args: $*"\nexit 7\n')
        script.chmod(0o755)
        proc = subprocess.run(
            [sys.executable, "-B", "-c", "import socket_patch; socket_patch.main()", "apply", "--yes"],
            cwd=self.tmp.name, capture_output=True, text=True)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (7, "args: apply --yes\n", ""))


if __name__ == "__main__":
    unittest.main()

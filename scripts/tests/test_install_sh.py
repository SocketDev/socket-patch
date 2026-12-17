"""Offline regressions for scripts/install.sh against a local release origin.

The origin is a loopback HTTP server that answers the two asset paths a
releases base must serve, plus the `<base>/latest` redirect. Every run points
the HTTPS proxy at a dead port, so an install that reached for any real host
would fail: a passing install proves the origin under test was the only one
contacted.
"""

import gzip
import hashlib
import http.server
import io
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest


INSTALL_SH = Path(__file__).parents[1] / "install.sh"
WGET_STANDIN = Path(__file__).parent / "fixtures" / "wget_standin.py"

DEAD_PROXY = "http://127.0.0.1:9"
# A URL on a port nothing listens on.
NOWHERE = "http://127.0.0.1:9/gone"


def archive_for(version):
    body = f'#!/bin/sh\necho "socket-patch {version}"\n'.encode()
    out = io.BytesIO()
    # mtime=0 keeps the bytes the same from one call to the next.
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            info = tarfile.TarInfo("socket-patch")
            info.size = len(body)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


class Origin:
    """A scriptable releases base: what is latest, what fails, what was asked."""

    def __init__(self):
        self.latest = "1.2.3"
        self.archives = {v: archive_for(v) for v in ("1.2.3", "1.2.4")}
        self.requests = []
        # Statuses to answer with, per path suffix, before serving normally.
        self.failures = {}
        # How many answers to cut off half-way through the body, per path suffix.
        self.cut_short = {}
        # Places to redirect to, per path suffix, before serving normally.
        self.detours = {}
        self.serves_latest_redirect = True
        self.redirect_location = None
        self.latest_after_archive = None
        self.wrong_checksum = False
        self.asked_archives = set()

    def checksums(self, version):
        digest = hashlib.sha256(self.archives[version]).hexdigest()
        if self.wrong_checksum:
            digest = "0" * 64
        return "".join(f"{digest}  {name}\n" for name in sorted(self.asked_archives)).encode()

    def answer(self, path):
        """Return (status, headers, body) for one GET."""
        self.requests.append(path)
        for suffix, statuses in self.failures.items():
            if path.endswith(suffix) and statuses:
                return statuses.pop(0), {}, b"unavailable\n"
        for suffix, locations in self.detours.items():
            if path.endswith(suffix) and locations:
                return 302, {"Location": locations.pop(0)}, b""
        if path == "/releases/latest":
            if not self.serves_latest_redirect:
                return 404, {}, b"not found\n"
            location = self.redirect_location or f"/releases/tag/v{self.latest}"
            return 302, {"Location": location}, b""
        parts = path.strip("/").split("/")
        if parts[:3] == ["releases", "latest", "download"] and len(parts) == 4:
            return self.asset(self.latest, parts[3])
        if parts[:2] == ["releases", "download"] and len(parts) == 4:
            return self.asset(parts[2].removeprefix("v"), parts[3])
        return 404, {}, b"not found\n"

    def asset(self, version, name):
        if version not in self.archives:
            return 404, {}, b"not found\n"
        if name == "SHA256SUMS":
            return 200, {}, self.checksums(version)
        if not name.startswith("socket-patch-"):
            return 404, {}, b"not found\n"
        self.asked_archives.add(name)
        body = self.archives[version]
        if self.latest_after_archive:
            self.latest, self.latest_after_archive = self.latest_after_archive, None
        return 200, {}, body

    def cuts_short(self, path):
        for suffix, left in self.cut_short.items():
            if path.endswith(suffix) and left:
                self.cut_short[suffix] = left - 1
                return True
        return False

    def count(self, suffix):
        return sum(1 for path in self.requests if path.endswith(suffix))


class Harness(unittest.TestCase):
    def setUp(self):
        self.origin = origin = Origin()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, headers, body = origin.answer(self.path)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if status == 200 and origin.cuts_short(self.path):
                    body = body[:len(body) // 2]
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.tmp = Path(tempfile.mkdtemp(prefix="install-sh-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}/releases"
        self.binary = self.tmp / "bin" / "socket-patch"

    def install(self, **overrides):
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.tmp),
            # The installer's scratch directory goes under this test's own.
            "TMPDIR": str(self.tmp),
            "SOCKET_PATCH_BASE_URL": self.base,
            "SOCKET_PATCH_INSTALL_DIR": str(self.tmp / "bin"),
            "SOCKET_PATCH_RETRY_DELAY": "0",
            "HTTPS_PROXY": DEAD_PROXY,
            "https_proxy": DEAD_PROXY,
        }
        env.update(overrides)
        return subprocess.run(
            ["sh", str(INSTALL_SH)], env=env, capture_output=True, text=True, timeout=120)

    def installed_version(self):
        out = subprocess.run([str(self.binary), "--version"], capture_output=True, text=True)
        return out.stdout.strip()

    def assert_not_installed(self, run):
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertFalse(self.binary.exists())


class InstallShTest(Harness):
    def test_latest_is_resolved_once_and_both_files_are_pinned(self):
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")
        self.assertEqual(self.origin.requests[0], "/releases/latest")
        self.assertEqual(len(self.origin.requests), 3)
        for path in self.origin.requests[1:]:
            self.assertTrue(path.startswith("/releases/download/v1.2.3/"), path)

    def test_release_published_between_the_two_downloads_still_installs(self):
        self.origin.latest_after_archive = "1.2.4"
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.latest, "1.2.4")
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")

    def test_absolute_redirect_location_is_accepted(self):
        self.origin.redirect_location = (
            "https://github.com/SocketDev/socket-patch/releases/tag/v1.2.4?ref=probe")
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.4")

    def test_base_without_the_latest_redirect_uses_the_per_file_latest_path(self):
        self.origin.serves_latest_redirect = False
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")
        for path in self.origin.requests[1:]:
            self.assertTrue(path.startswith("/releases/latest/download/"), path)

    def test_unresolved_latest_fails_closed_when_a_release_lands_mid_install(self):
        self.origin.serves_latest_redirect = False
        self.origin.latest_after_archive = "1.2.4"
        run = self.install()
        self.assert_not_installed(run)
        self.assertIn("checksum mismatch", run.stderr)

    def test_redirect_to_something_other_than_a_release_tag_is_ignored(self):
        for location in ("/releases/tag/../../evil", "/releases/tag/v1.2", "/login",
                         "/login?next=/releases/tag/v1.2.4"):
            with self.subTest(location=location):
                self.origin.requests.clear()
                self.origin.redirect_location = location
                run = self.install()
                self.assertEqual(run.returncode, 0, run.stderr)
                for path in self.origin.requests[1:]:
                    self.assertTrue(path.startswith("/releases/latest/download/"), path)

    def test_tag_redirect_need_not_sit_under_a_releases_path(self):
        self.origin.redirect_location = "/mirror/tag/v1.2.4"
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.4")
        for path in self.origin.requests[1:]:
            self.assertTrue(path.startswith("/releases/download/v1.2.4/"), path)

    def test_failed_latest_lookup_is_retried_before_anything_is_downloaded(self):
        self.origin.failures["/releases/latest"] = [504, 503]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.requests[:3], ["/releases/latest"] * 3)
        for path in self.origin.requests[3:]:
            self.assertTrue(path.startswith("/releases/download/v1.2.3/"), path)
        self.assertIn("/releases/latest: HTTP 504, retrying", run.stderr)

    def test_latest_lookup_is_retried_on_every_retryable_status(self):
        self.origin.failures["/releases/latest"] = [408, 425, 429]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 4)
        for status in (408, 425, 429):
            self.assertIn(f"/releases/latest: HTTP {status}, retrying", run.stderr)
        for path in self.origin.requests[4:]:
            self.assertTrue(path.startswith("/releases/download/v1.2.3/"), path)

    def test_latest_lookup_is_retried_on_a_misdirected_request(self):
        self.origin.failures["/releases/latest"] = [421]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 2)
        self.assertIn("/releases/latest: HTTP 421, retrying", run.stderr)
        for path in self.origin.requests[2:]:
            self.assertTrue(path.startswith("/releases/download/v1.2.3/"), path)

    def test_download_is_retried_on_every_retryable_4xx(self):
        self.origin.failures[".tar.gz"] = [408, 421, 425, 429]
        run = self.install(SOCKET_PATCH_DOWNLOAD_ATTEMPTS="5")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count(".tar.gz"), 5)
        for status in (408, 421, 425, 429):
            self.assertIn(f"HTTP {status}, retrying", run.stderr)

    def test_tag_without_a_leading_v_is_not_pinned(self):
        # The pinned path is built with a v, so a tag without one cannot be it.
        self.origin.redirect_location = "/releases/tag/1.2.3"
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("did not name a release", run.stderr)
        for path in self.origin.requests[1:]:
            self.assertTrue(path.startswith("/releases/latest/download/"), path)

    def test_redirect_with_an_escape_or_stray_character_is_not_a_tag(self):
        for location in ("/releases/tag/v1.2.3\\nfoo",
                         "/releases/tag/v1.2.3\\n/../../elsewhere",
                         "/releases/tag/v1.2.3%0Av9.9.9",
                         "/releases/tag/v1.2.3;x"):
            with self.subTest(location=location):
                self.origin.requests.clear()
                self.origin.redirect_location = location
                run = self.install()
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn("did not name a release", run.stderr)
                for path in self.origin.requests[1:]:
                    self.assertTrue(path.startswith("/releases/latest/download/"), path)

    def test_retry_wait_stops_doubling_at_a_minute(self):
        front = self.tmp / "sleeps"
        front.mkdir()
        (front / "sleep").write_text(f'#!/bin/sh\necho "$1" >> {shlex.quote(str(front / "log"))}\n')
        (front / "sleep").chmod(0o755)
        path = str(front) + os.pathsep + os.environ["PATH"]
        self.origin.failures[".tar.gz"] = [503] * 5
        run = self.install(PATH=path, SOCKET_PATCH_DOWNLOAD_ATTEMPTS="6",
                           SOCKET_PATCH_RETRY_DELAY="20")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((front / "log").read_text().split(), ["20", "40", "60", "60", "60"])
        (front / "log").unlink()
        self.origin.failures[".tar.gz"] = [503] * 2
        run = self.install(PATH=path, SOCKET_PATCH_RETRY_DELAY="90")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((front / "log").read_text().split(), ["90", "90"])
        (front / "log").unlink()
        self.origin.failures["/releases/latest"] = [503] * 5
        run = self.install(PATH=path, SOCKET_PATCH_DOWNLOAD_ATTEMPTS="6",
                           SOCKET_PATCH_RETRY_DELAY="20")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((front / "log").read_text().split(), ["20", "40", "60", "60", "60"])

    def test_latest_lookup_is_not_retried_on_a_final_status(self):
        self.origin.failures["/releases/latest"] = [403]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 1)
        self.assertNotIn("retrying", run.stderr)
        for path in self.origin.requests[1:]:
            self.assertTrue(path.startswith("/releases/latest/download/"), path)

    def test_base_with_an_upper_case_scheme_is_still_resolved_once(self):
        run = self.install(SOCKET_PATCH_BASE_URL=self.base.replace("http://", "HTTP://"))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.requests[0], "/releases/latest")
        for path in self.origin.requests[1:]:
            self.assertTrue(path.startswith("/releases/download/v1.2.3/"), path)

    def test_latest_lookup_that_keeps_failing_says_latest_is_unresolved(self):
        self.origin.failures["/releases/latest"] = [503] * 50
        run = self.install(SOCKET_PATCH_DOWNLOAD_ATTEMPTS="2")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 2)
        self.assertIn("/releases/latest did not name a release", run.stderr)
        for path in self.origin.requests[2:]:
            self.assertTrue(path.startswith("/releases/latest/download/"), path)

    def test_setting_that_is_not_a_plain_number_falls_back_to_the_default(self):
        self.origin.failures[".tar.gz"] = [503] * 50
        for attempts in ("0", "00", "08", "four", "9" * 20):
            with self.subTest(attempts=attempts):
                self.origin.requests.clear()
                run = self.install(SOCKET_PATCH_DOWNLOAD_ATTEMPTS=attempts)
                self.assert_not_installed(run)
                self.assertIn("failed after 4 attempts (HTTP 503)", run.stderr)
        for delay in ("08", "1.5", "9" * 20):
            with self.subTest(delay=delay):
                run = self.install(
                    SOCKET_PATCH_DOWNLOAD_ATTEMPTS="2", SOCKET_PATCH_RETRY_DELAY=delay)
                self.assert_not_installed(run)
                self.assertIn("HTTP 503, retrying in 2s", run.stderr)
                self.assertIn("failed after 2 attempts (HTTP 503)", run.stderr)

    def test_pinned_version_asks_for_no_latest(self):
        run = self.install(SOCKET_PATCH_VERSION="v1.2.4")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.4")
        self.assertEqual(self.origin.count("/releases/latest"), 0)

    def test_transient_503_is_retried(self):
        self.origin.failures[".tar.gz"] = [503, 503]
        self.origin.failures["SHA256SUMS"] = [502]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")
        self.assertEqual(self.origin.count(".tar.gz"), 3)
        self.assertEqual(self.origin.count("SHA256SUMS"), 2)
        self.assertIn("HTTP 503, retrying", run.stderr)

    def test_non_standard_status_above_500_is_retried(self):
        # GitHub's release CDN answered 618 to SHA256SUMS in CI on 2026-11-30.
        self.origin.failures["SHA256SUMS"] = [618]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("SHA256SUMS"), 2)

    def test_persistent_503_gives_up_and_names_the_url(self):
        self.origin.failures[".tar.gz"] = [503] * 50
        run = self.install()
        self.assert_not_installed(run)
        self.assertEqual(self.origin.count(".tar.gz"), 4)
        self.assertEqual(self.origin.count("SHA256SUMS"), 0)
        self.assertIn(f"{self.base}/download/v1.2.3/socket-patch-", run.stderr)
        self.assertIn("failed after 4 attempts (HTTP 503)", run.stderr)

    def test_404_fails_at_once(self):
        run = self.install(SOCKET_PATCH_VERSION="9.9.9")
        self.assert_not_installed(run)
        self.assertEqual(self.origin.count(".tar.gz"), 1)
        self.assertIn(f"{self.base}/download/v9.9.9/socket-patch-", run.stderr)
        self.assertIn("returned HTTP 404", run.stderr)

    def test_curl_config_that_fails_on_http_errors_keeps_the_status(self):
        (self.tmp / ".curlrc").write_text("fail\n")
        run = self.install(SOCKET_PATCH_VERSION="9.9.9")
        self.assert_not_installed(run)
        self.assertEqual(self.origin.count(".tar.gz"), 1)
        self.assertIn("returned HTTP 404", run.stderr)
        self.origin.requests.clear()
        self.origin.failures["/releases/latest"] = [403]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 1)
        self.assertNotIn("retrying", run.stderr)
        self.origin.requests.clear()
        self.origin.failures["/releases/latest"] = [503]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 2)

    def test_origin_that_does_not_answer_is_retried_then_reported(self):
        self.server.shutdown()
        self.server.server_close()
        run = self.install(SOCKET_PATCH_DOWNLOAD_ATTEMPTS="2")
        self.assert_not_installed(run)
        self.assertIn("failed after 2 attempts (no complete response: curl: (7) ", run.stderr)

    def test_redirect_to_a_host_that_does_not_answer_is_retried(self):
        self.origin.detours[".tar.gz"] = [NOWHERE]
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")
        self.assertEqual(self.origin.count(".tar.gz"), 2)
        self.assertIn("no complete response", run.stderr)

    def test_download_cut_off_part_way_is_retried(self):
        self.origin.cut_short[".tar.gz"] = 2
        self.origin.cut_short["SHA256SUMS"] = 1
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")
        self.assertEqual(self.origin.count(".tar.gz"), 3)
        self.assertEqual(self.origin.count("SHA256SUMS"), 2)
        self.assertRegex(run.stderr, r"no complete response: curl: \(18\) .*, retrying in 0s")

    def test_download_always_cut_off_installs_nothing(self):
        self.origin.cut_short[".tar.gz"] = 50
        run = self.install()
        self.assert_not_installed(run)
        self.assertEqual(self.origin.count(".tar.gz"), 4)
        self.assertIn("failed after 4 attempts (no complete response: curl: (18) ", run.stderr)

    def test_base_that_is_a_directory_of_files_still_installs(self):
        self.assertEqual(self.install().returncode, 0)
        self.binary.unlink()
        (archive,) = self.origin.asked_archives
        files = self.tmp / "releases" / "latest" / "download"
        files.mkdir(parents=True)
        (files / archive).write_bytes(self.origin.archives["1.2.4"])
        digest = hashlib.sha256(self.origin.archives["1.2.4"]).hexdigest()
        (files / "SHA256SUMS").write_text(f"{digest}  {archive}\n")
        self.origin.requests.clear()
        run = self.install(SOCKET_PATCH_BASE_URL=f"file://{self.tmp}/releases")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.4")
        self.assertEqual(self.origin.requests, [])
        self.assertNotIn("retrying", run.stderr)
        self.assertNotIn("did not name a release", run.stderr)

    def test_checksum_mismatch_installs_nothing_and_is_not_retried(self):
        self.origin.wrong_checksum = True
        run = self.install()
        self.assert_not_installed(run)
        self.assertIn("checksum mismatch", run.stderr)
        self.assertEqual(self.origin.count(".tar.gz"), 1)


class WgetInstallTest(Harness):
    """The same origin with curl hidden, so the script takes its wget branch.

    `standin` names the build scripts/tests/fixtures/wget_standin.py imitates.
    Left empty, the test runs against the wget on this machine.
    """

    standin = ""

    def setUp(self):
        if not self.standin and shutil.which("wget") is None:
            self.skipTest("wget is not installed")
        super().setUp()
        hidden = {"curl", "wget"} if self.standin else {"curl"}
        shadows = []
        if self.standin:
            front = self.tmp / "path" / "standin"
            front.mkdir(parents=True)
            (front / "wget").write_text(
                f'#!/bin/sh\nWGET_STANDIN={self.standin} exec '
                f'{shlex.quote(sys.executable)} {shlex.quote(str(WGET_STANDIN))} "$@"\n')
            (front / "wget").chmod(0o755)
            shadows.append(str(front))
        for index, directory in enumerate(os.environ["PATH"].split(os.pathsep)):
            if not os.path.isdir(directory):
                continue
            shadow = self.tmp / "path" / str(index)
            shadow.mkdir(parents=True)
            for entry in os.listdir(directory):
                if entry not in hidden:
                    os.symlink(os.path.join(directory, entry), shadow / entry)
            shadows.append(str(shadow))
        self.path = os.pathsep.join(shadows)

    def can_refuse_redirects(self):
        if self.standin:
            return self.standin == "gnu"
        described = subprocess.run(["wget", "--help"], capture_output=True, text=True)
        return "--max-redirect" in described.stdout + described.stderr

    def test_installs_without_following_the_latest_redirect(self):
        run = self.install(PATH=self.path)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.installed_version(), "socket-patch 1.2.3")
        if self.can_refuse_redirects():
            # A wget that can be told not to follow resolves "latest" once.
            self.assertEqual(self.origin.requests[0], "/releases/latest")
            asked = self.origin.requests[1:]
            pinned = "/releases/download/v1.2.3/"
        else:
            asked = self.origin.requests
            pinned = "/releases/latest/download/"
        self.assertEqual(len(asked), 2, self.origin.requests)
        for path in asked:
            self.assertTrue(path.startswith(pinned), path)

    def test_redirect_to_a_host_that_does_not_answer_is_retried(self):
        self.origin.detours[".tar.gz"] = [NOWHERE]
        run = self.install(PATH=self.path)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count(".tar.gz"), 2)
        self.assertIn("no complete response", run.stderr)

    def test_origin_that_does_not_answer_is_retried_then_reported(self):
        self.server.shutdown()
        self.server.server_close()
        run = self.install(PATH=self.path, SOCKET_PATCH_DOWNLOAD_ATTEMPTS="2")
        self.assert_not_installed(run)
        self.assertIn("failed after 2 attempts (no complete response", run.stderr)

    def test_transient_503_is_retried(self):
        self.origin.failures[".tar.gz"] = [503]
        run = self.install(PATH=self.path)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count(".tar.gz"), 2)
        self.assertIn("HTTP 503, retrying", run.stderr)

    def test_404_fails_at_once(self):
        run = self.install(PATH=self.path, SOCKET_PATCH_VERSION="9.9.9")
        self.assert_not_installed(run)
        self.assertEqual(self.origin.count(".tar.gz"), 1)
        self.assertIn("returned HTTP 404", run.stderr)


class GnuWgetStandinTest(WgetInstallTest):
    standin = "gnu"


class MinimalWgetStandinTest(WgetInstallTest):
    """A wget without -S: only its exit status says how a download went."""

    standin = "minimal"

    def test_transient_503_is_retried(self):
        self.origin.failures[".tar.gz"] = [503]
        run = self.install(PATH=self.path)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.origin.count(".tar.gz"), 2)
        self.assertIn("no complete response", run.stderr)

    def test_404_fails_at_once(self):
        # Without the status, a 404 looks like any other failure.
        run = self.install(PATH=self.path, SOCKET_PATCH_VERSION="9.9.9",
                           SOCKET_PATCH_DOWNLOAD_ATTEMPTS="2")
        self.assert_not_installed(run)
        self.assertEqual(self.origin.count(".tar.gz"), 2)
        self.assertIn("failed after 2 attempts (no complete response", run.stderr)


class NoTriesWgetStandinTest(MinimalWgetStandinTest):
    """A wget that lists --max-redirect and then refuses -t and -S."""

    standin = "notries"

    def test_latest_lookup_it_cannot_make_is_skipped_without_waiting(self):
        run = self.install(PATH=self.path)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("retrying", run.stderr)
        self.assertEqual(self.origin.count("/releases/latest"), 0)


class BasicWgetStandinTest(WgetInstallTest):
    standin = "basic"


if __name__ == "__main__":
    unittest.main()

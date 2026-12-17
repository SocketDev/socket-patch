#!/bin/sh
set -eu

# Socket Patch installer
# Usage:
#   curl -fsSL https://install.socket.dev/patch | sh
#
# install.socket.dev/patch serves a byte-for-byte copy of this file; the URL
# above and the raw.githubusercontent.com path to this script are
# interchangeable. See docs/installer-hosting.md for how the copy is published.
#
# Override the version that gets installed by exporting SOCKET_PATCH_VERSION:
#   curl -fsSL https://install.socket.dev/patch | SOCKET_PATCH_VERSION=3.0.0 sh
#
# Override where the archives come from with SOCKET_PATCH_BASE_URL — a releases
# base that answers GitHub's two asset paths, `<base>/latest/download/<file>`
# and `<base>/download/v<ver>/<file>`. A base that also redirects `<base>/latest`
# to `<base>/tag/v<ver>`, as GitHub does, gets "latest" resolved once for both
# files. Use it to install without reaching github.com at all:
#
#   … | SOCKET_PATCH_BASE_URL=https://install.socket.dev/patch/SocketDev/socket-patch/releases sh
#
# install.socket.dev relays those exact paths from the GitHub release, which is
# why one template covers both origins. Whichever origin is used, the archive is
# still verified against the SHA256SUMS fetched from that same origin.
#
# Override where the binary is installed with SOCKET_PATCH_INSTALL_DIR.
#
# A download that fails in a way worth retrying is tried again.
# SOCKET_PATCH_DOWNLOAD_ATTEMPTS sets how many tries each download gets
# (default 4, 1 to 999). SOCKET_PATCH_RETRY_DELAY sets the seconds to wait
# before the second try (default 2, 0 to 9999); the wait doubles after each
# failure, up to a minute.

REPO="SocketDev/socket-patch"
BINARY="socket-patch"
VERSION="${SOCKET_PATCH_VERSION:-latest}"
# Releases base. Default is GitHub; see the SOCKET_PATCH_BASE_URL note above for
# installing through install.socket.dev instead. Trailing slashes are trimmed so
# a base with one does not produce `//download`.
RELEASES_BASE="${SOCKET_PATCH_BASE_URL:-https://github.com/${REPO}/releases}"
while :; do
  case "$RELEASES_BASE" in
    */) RELEASES_BASE="${RELEASES_BASE%/}" ;;
    *) break ;;
  esac
done

# Detect platform
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64)  TARGET="aarch64-apple-darwin" ;;
      x86_64) TARGET="x86_64-apple-darwin" ;;
      *)      echo "Error: unsupported architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    # Detect libc: musl or glibc
    detect_libc() {
      if ldd --version 2>&1 | grep -qi musl; then
        echo "musl"
        return
      fi
      # `[ -e ]` cannot take a glob (SC2144): with several matches it is a
      # syntax error, with none it tests the literal pattern. Loop instead.
      for loader in /lib/ld-musl-*.so.1; do
        if [ -e "$loader" ]; then
          echo "musl"
          return
        fi
      done
      echo "gnu"
    }
    LIBC="$(detect_libc)"
    case "$ARCH" in
      x86_64)
        if [ "$LIBC" = "musl" ]; then TARGET="x86_64-unknown-linux-musl"
        else TARGET="x86_64-unknown-linux-gnu"; fi ;;
      aarch64)
        if [ "$LIBC" = "musl" ]; then TARGET="aarch64-unknown-linux-musl"
        else TARGET="aarch64-unknown-linux-gnu"; fi ;;
      armv7l)
        if [ "$LIBC" = "musl" ]; then TARGET="arm-unknown-linux-musleabihf"
        else TARGET="arm-unknown-linux-gnueabihf"; fi ;;
      i686)
        if [ "$LIBC" = "musl" ]; then TARGET="i686-unknown-linux-musl"
        else TARGET="i686-unknown-linux-gnu"; fi ;;
      *) echo "Error: unsupported architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Error: unsupported OS: $OS" >&2
    exit 1
    ;;
esac

# Detect downloader. `fetch_once <dest> <url>` writes the body to <dest> and
# prints the HTTP status of the final response, or 000 when no complete
# response arrived: a transfer cut off part-way counts as none, whatever
# status it started with. What the downloader said about that is left in
# <dest>.err.
# `probe_redirect <url>` asks for <url> without following a redirect and prints
# "<status> <location>": 000 when no response arrived, and a location only when
# the answer is a redirect. It prints nothing when the downloader cannot be
# told not to follow.
if command -v curl >/dev/null 2>&1; then
  # A curl config that sets `fail` turns an HTTP error into exit status 22.
  # The response was complete, so the status curl printed still stands.
  fetch_once() {
    fo_exit=0
    fo_status="$(curl -sSL -o "$1" -w '%{http_code}' "$2" 2>"$1.err")" || fo_exit=$?
    if [ "$fo_exit" -eq 0 ]; then
      # A transfer that is not HTTP, such as a file:// base, has no status.
      if [ "$fo_status" = 000 ]; then fo_status=200; fi
    elif [ "$fo_exit" -eq 22 ]; then
      case "$fo_status" in
        [4-9][0-9][0-9]) ;;
        *) fo_status=000 ;;
      esac
    else
      fo_status=000
    fi
    printf '%s\n' "$fo_status"
  }
  probe_redirect() {
    pr_exit=0
    pr_answer="$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "$1" 2>/dev/null)" \
      || pr_exit=$?
    if [ "$pr_exit" -ne 0 ]; then
      case "$pr_exit:$pr_answer" in
        22:[4-9][0-9][0-9]\ *) ;;
        *) pr_answer=000 ;;
      esac
    fi
    printf '%s\n' "$pr_answer"
  }
elif command -v wget >/dev/null 2>&1; then
  # GNU wget retries by itself and follows redirects unless told not to.
  # Other builds, BusyBox's among them, follow redirects too but have neither
  # option; with those "latest" is left for the origin to resolve. So it is
  # when a build lists --max-redirect and then refuses -t or -S.
  if wget --help 2>&1 | grep -q -e '--max-redirect'; then
    wget_once() { wget -t 1 "$@"; }
    probe_redirect() {
      wget_once --max-redirect=0 -S -qO /dev/null "$1" 2>&1 | awk '
        $1 ~ /^HTTP\// { code = $2 }
        tolower($1) == "location:" { location = $2 }
        tolower($0) ~ /option/ { refused = 1 }
        END {
          if (code ~ /^[1-9][0-9][0-9]$/) print code, location
          else if (!refused) print "000"
        }' || true
    }
  else
    wget_once() { wget "$@"; }
    probe_redirect() { :; }
  fi
  # wget reports an HTTP error only through its exit status, so the status is
  # read from the response headers `-S` prints, which are indented. One that
  # cannot be read, or a success or redirect status on a transfer wget gave up
  # on, counts as no complete response and is retried. The lines that are not
  # headers are wget's own messages. A wget that refuses one of these options
  # is asked again without them; only its exit status then says how it went,
  # so every failure counts as no complete response.
  fetch_once() {
    if wget_once -S -qO "$1" "$2" 2>"$1.headers"; then
      echo 200
    elif ! grep -q '^ *HTTP/' "$1.headers" && grep -qi 'option' "$1.headers"; then
      if wget -qO "$1" "$2" 2>"$1.err"; then echo 200; else echo 000; fi
    else
      awk '$1 ~ /^HTTP\// { code = $2 }
        END { print ((code ~ /^[014-9][0-9][0-9]$/) ? code : "000") }' "$1.headers"
      grep -v '^ ' "$1.headers" >"$1.err" || true
    fi
    rm -f "$1.headers"
  }
else
  echo "Error: curl or wget is required" >&2
  exit 1
fi

# Release downloads fail now and then with a 5xx from the origin or its CDN
# (GitHub's has also answered a non-standard 618), and one failed request used
# to fail the whole install. Retry any status of 500 or above, the four 4xx
# that mean "try again" (408, 421, 425, 429), and a request that got no
# complete response, with a delay that doubles up to a minute. Any other 4xx
# is final, and so is a checksum mismatch further down. Every failure names
# the URL, so a report says which host answered.
DOWNLOAD_ATTEMPTS="${SOCKET_PATCH_DOWNLOAD_ATTEMPTS:-4}"
RETRY_DELAY="${SOCKET_PATCH_RETRY_DELAY:-2}"
# Each setting is a plain whole number: 1 to 999 attempts, 0 to 9999 seconds.
# Anything else, a leading zero included, falls back to the default.
case "$DOWNLOAD_ATTEMPTS" in '' | *[!0-9]* | 0* | ????*) DOWNLOAD_ATTEMPTS=4 ;; esac
case "$RETRY_DELAY" in
  0) ;;
  '' | *[!0-9]* | 0* | ?????*) RETRY_DELAY=2 ;;
esac
# The wait stops doubling at a minute, or at the first wait if that is longer.
RETRY_CAP=60
if [ "$RETRY_DELAY" -gt "$RETRY_CAP" ]; then RETRY_CAP="$RETRY_DELAY"; fi

download() {
  dl_dest="$1"
  dl_url="$2"
  dl_try=1
  dl_wait="$RETRY_DELAY"
  while :; do
    dl_status="$(fetch_once "$dl_dest" "$dl_url")"
    dl_detail="$(head -n 1 "${dl_dest}.err" 2>/dev/null || true)"
    rm -f "${dl_dest}.err"
    case "$dl_status" in
      2??) return 0 ;;
      408 | 421 | 425 | 429 | [5-9]??) dl_reason="HTTP ${dl_status}" ;;
      [1-9]??)
        rm -f "$dl_dest"
        echo "Error: ${dl_url} returned HTTP ${dl_status}" >&2
        return 1
        ;;
      *) dl_reason="no complete response${dl_detail:+: ${dl_detail}}" ;;
    esac
    rm -f "$dl_dest"
    if [ "$dl_try" -ge "$DOWNLOAD_ATTEMPTS" ]; then
      echo "Error: ${dl_url} failed after ${dl_try} attempts (${dl_reason})" >&2
      return 1
    fi
    echo "${dl_url}: ${dl_reason}, retrying in ${dl_wait}s" >&2
    sleep "$dl_wait"
    dl_wait=$((dl_wait * 2))
    if [ "$dl_wait" -gt "$RETRY_CAP" ]; then dl_wait="$RETRY_CAP"; fi
    dl_try=$((dl_try + 1))
  done
}

# Locate a SHA-256 implementation. shasum and sha256sum cover macOS + Linux.
if command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
else
  echo "Error: shasum or sha256sum is required for integrity verification" >&2
  exit 1
fi

# Pick install directory. An explicit SOCKET_PATCH_INSTALL_DIR wins over both
# defaults — needed for unprivileged installs into a toolchain-managed prefix,
# and for testing the script without writing to a system path.
if [ -n "${SOCKET_PATCH_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$SOCKET_PATCH_INSTALL_DIR"
  mkdir -p "$INSTALL_DIR"
elif [ -w /usr/local/bin ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
fi

# Create temp dir with cleanup
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# Resolve "latest" once, so the archive and its SHA256SUMS come from the same
# release. Asking for <base>/latest/download/<file> twice resolves "latest"
# twice, and a release published in between pairs a new archive with the old
# checksums. <base>/latest redirects to <base>/tag/v<version> on GitHub and on
# install.socket.dev; the tag is read from that redirect and both files are
# then fetched from <base>/download/v<version>/. The question is retried like
# a download. A file: base has no redirect to read.
case "$RELEASES_BASE" in
  [Ff][Ii][Ll][Ee]:*) probe_redirect() { :; } ;;
esac
if [ "$VERSION" = "latest" ]; then
  rl_try=1
  rl_wait="$RETRY_DELAY"
  while :; do
    rl_answer="$(probe_redirect "${RELEASES_BASE}/latest")"
    case "${rl_answer%% *}" in
      000) rl_reason="no response" ;;
      408 | 421 | 425 | 429 | [5-9]??) rl_reason="HTTP ${rl_answer%% *}" ;;
      *) break ;;
    esac
    if [ "$rl_try" -ge "$DOWNLOAD_ATTEMPTS" ]; then
      break
    fi
    echo "${RELEASES_BASE}/latest: ${rl_reason}, retrying in ${rl_wait}s" >&2
    sleep "$rl_wait"
    rl_wait=$((rl_wait * 2))
    if [ "$rl_wait" -gt "$RETRY_CAP" ]; then rl_wait="$RETRY_CAP"; fi
    rl_try=$((rl_try + 1))
  done
  case "$rl_answer" in
    *" "*) LATEST_TAG="${rl_answer#* }" ;;
    *) LATEST_TAG="" ;;
  esac
  LATEST_TAG="${LATEST_TAG%%[?#]*}"
  case "$LATEST_TAG" in
    */tag/*) LATEST_TAG="${LATEST_TAG##*/tag/}" ;;
    *) LATEST_TAG="" ;;
  esac
  # The tag goes into a URL path, so accept a release version and nothing
  # else: no character outside a version's, a line break included, and the
  # leading v that the download path below is built with.
  case "$LATEST_TAG" in
    *[!0-9A-Za-z.+-]*) LATEST_TAG="" ;;
  esac
  if printf '%s\n' "$LATEST_TAG" \
    | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'; then
    VERSION="${LATEST_TAG#v}"
    echo "Latest release is ${VERSION}"
  elif [ -n "$rl_answer" ]; then
    echo "${RELEASES_BASE}/latest did not name a release; each file resolves \"latest\" itself" >&2
  fi
fi

# Pick the release path. Tagged versions are served from
# <base>/download/v<version>/. A base that answers the two asset paths but not
# the <base>/latest redirect leaves "latest" unresolved; the origin then
# resolves it per file, as it always did.
if [ "$VERSION" = "latest" ]; then
  BASE_URL="${RELEASES_BASE}/latest/download"
else
  BASE_URL="${RELEASES_BASE}/download/v${VERSION#v}"
fi

ARCHIVE="${BINARY}-${TARGET}.tar.gz"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
SHA_URL="${BASE_URL}/SHA256SUMS"

echo "Downloading ${ARCHIVE}..."
download "${TMPDIR}/${ARCHIVE}" "${ARCHIVE_URL}"

echo "Downloading SHA256SUMS..."
download "${TMPDIR}/SHA256SUMS" "${SHA_URL}"

# Verify the tarball matches the published checksum before extraction. The
# SHA256SUMS file follows the standard "<hex>  <filename>" format, one line
# per release artifact.
EXPECTED="$(awk -v a="${ARCHIVE}" '$2 == a || $2 == "*"a {print $1; exit}' "${TMPDIR}/SHA256SUMS")"
if [ -z "${EXPECTED}" ]; then
  echo "Error: no checksum entry for ${ARCHIVE} in SHA256SUMS" >&2
  exit 1
fi
ACTUAL="$(sha256 "${TMPDIR}/${ARCHIVE}")"
if [ "${EXPECTED}" != "${ACTUAL}" ]; then
  echo "Error: checksum mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

tar xzf "${TMPDIR}/${ARCHIVE}" -C "${TMPDIR}"

# Install
install -m 755 "${TMPDIR}/${BINARY}" "${INSTALL_DIR}/${BINARY}"
echo "Installed ${BINARY} to ${INSTALL_DIR}/${BINARY}"

# Print version
"${INSTALL_DIR}/${BINARY}" --version 2>/dev/null || true

# Warn if not on PATH
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Warning: ${INSTALL_DIR} is not on your PATH."
    echo "Add it with:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

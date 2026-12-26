#!/bin/bash
# ctx.sh <dir> <cli> <stage.py>: the build context of the two Dockerfiles here: a Gemfile for bcrypt 3.1.20
# (a native gem) and rack, their lock without the BUNDLED WITH and CHECKSUMS sections (the image's Bundler is
# older than the host's), the two `.gem` files in vendor/cache (so the build needs no network), the CLI and
# ../../stage.py. The CLI is built on this machine (glibc 2.39): the base image must not be older (trixie).
#   dockerd > log 2>&1 &   docker pull ruby:3.3-trixie
#   docker build --network=none --no-cache --progress=plain -f Dockerfile.layers .    (and Dockerfile.onerun)
#   docker run --rm --network=none <image of Dockerfile.layers> socket-patch apply --offline
set -e
C=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; STAGE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export GEM_HOME=$C/../gemhome BUNDLE_USER_HOME=$C/../bhome
cd "$C"; printf 'source "https://rubygems.org"\ngem "bcrypt", "3.1.20"\ngem "rack", "3.2.9"\n' > Gemfile
bundle lock --add-platform ruby >/dev/null; bundle config set --local path "$C/../tmpbundle" >/dev/null; bundle cache --all-platforms >/dev/null; rm -rf .bundle
python3 - <<'P'
import re
t = open('Gemfile.lock').read()
t = re.sub(r'\nCHECKSUMS\n(  .*\n)+', '', t); t = re.sub(r'\nBUNDLED WITH\n.*\n', '', t)
open('Gemfile.lock', 'w').write(t)
P
cp "$BIN" socket-patch; cp "$STAGE" stage.py; cp "$HERE"/Dockerfile.* .

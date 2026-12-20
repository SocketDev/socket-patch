#!/usr/bin/env python3
"""Derive a stand-in that also answers the public proxy's routes
(`/patch/by-package/`, `/patch/view/`), for a run without a token.
usage: mkproxy.py <hapi.py or a file derived from it> > hapi_proxy.py
  python3 hapi_proxy.py <port> <log> left-pad@1.3.0 left-pad@1.3.0=README.md
  socket-patch get pkg:npm/left-pad@1.3.0 --mode agent
      --proxy-url http://127.0.0.1:<port> --patch-server-url http://127.0.0.1:<port>
Naming one release twice serves two free patches for it, which is what
puts `get`'s menu (and `show`'s "Which patch?") in front of a free user."""
import sys
src = open(sys.argv[1]).read()
old = '        self._log(f"GET {path}")\n'
assert old in src
sys.stdout.write(src.replace(old, old + '        path = path.replace("/patch/by-package/", "/patches/by-package/").replace("/patch/view/", "/patches/view/")\n'))

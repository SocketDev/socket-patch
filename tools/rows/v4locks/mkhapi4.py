#!/usr/bin/env python3
"""mkhapi4.py <out>: ../hapi.py with the patched and original bytes of the
named file inline in the `view` record (`blobContent`, `beforeBlobContent`),
which socket-patch v4.0.0 reads its patch content from."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
s = open(os.path.join(here, "..", "hapi.py")).read()
for old, new in [
    ('before = git_sha256(data); data = MARKER + data; after = git_sha256(data); m.size = len(data)',
     'before = git_sha256(data); before_b = data; data = MARKER + data; after = git_sha256(data); after_b = data; m.size = len(data)'),
    ('member=member, before=before, after=after,',
     'member=member, before=before, after=after, before_b=before_b, after_b=after_b,'),
    ('{"beforeHash": p["before"], "afterHash": p["after"]})]',
     '{"beforeHash": p["before"], "afterHash": p["after"], "blobContent": base64.b64encode(p["after_b"]).decode(), '
     '"beforeBlobContent": base64.b64encode(p["before_b"]).decode()})]'),
]:
    assert old in s, old
    s = s.replace(old, new)
open(sys.argv[1], "w").write(s)

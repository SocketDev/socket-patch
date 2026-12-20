#!/usr/bin/env python3
"""Derive a patch-service stand-in whose free text is hostile.
usage: mkhapi.py <path to ../hapi.py> > hapi_ctl.py
  HAPI_TEXT='TITLE\\x1b]0;PWNED\\x07 CLR\\x1b[2J\\x1b[H C1\\x9b2J BS\\x08\\x08 END' \\
      python3 hapi_ctl.py <port> <log> left-pad@1.3.0 is-odd@3.0.1
HAPI_TEXT (Python escapes; default "x") is appended to every free-text
field hapi.py serves: the description, the license, each advisory's
summary, description and CVE id, the batch answer's cveIds, ghsaIds and
title."""
import sys
src = open(sys.argv[1]).read()
for old, new in [
    ('port, logfile = int(sys.argv[1]), sys.argv[2]',
     'port, logfile = int(sys.argv[1]), sys.argv[2]\nHOSTILE = os.environ.get("HAPI_TEXT", "x").encode().decode("unicode_escape")'),
    ('"summary": "s", "severity": "high", "description": "d"',
     '"summary": "sum " + HOSTILE, "severity": "high", "description": "vd " + HOSTILE'),
    ('"description": "x", "license": "MIT", "tier": "free"}).encode())',
     '"description": "desc " + HOSTILE, "license": "MIT " + HOSTILE, "tier": "free"}).encode())'),
    ('"description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}} for p in hits]',
     '"description": "desc " + HOSTILE, "license": "MIT " + HOSTILE, "tier": "free", "vulnerabilities": {"GHSA-xxxx-yyyy-zzzz": {"cves": ["CVE-2026-0001" + HOSTILE], "summary": "sum " + HOSTILE, "severity": "high", "description": "vd " + HOSTILE}}} for p in hits]'),
    ('"tier": "free", "cveIds": [], "ghsaIds": [],',
     '"tier": "free", "cveIds": ["CVE-2026-0001" + HOSTILE], "ghsaIds": ["GHSA-xxxx-yyyy-zzzz" + HOSTILE],'),
    ('"severity": "high", "title": "fixture"}', '"severity": "high", "title": "fixture " + HOSTILE}'),
]:
    assert old in src, old
    src = src.replace(old, new)
sys.stdout.write(src)

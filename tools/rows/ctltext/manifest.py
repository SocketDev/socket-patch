#!/usr/bin/env python3
"""Write .socket/manifest.json in the current directory with control
characters after one package key, one file path and every free-text field
(run in a project that has left-pad 1.3.0 and is-odd 3.0.1 installed)."""
import json, os
H = "\x1b]0;PWNED\x07\x1b[2J\u009b2J\x08"
def rec(uuid, path, text):
    return {"uuid": uuid, "exportedAt": "2026-01-01T00:00:00Z",
            "files": {path: {"beforeHash": "a" * 64, "afterHash": "b" * 64}},
            "vulnerabilities": {"GHSA-xxxx-yyyy-zzzz" + text: {"cves": ["CVE-2026-0001" + text], "summary": "sum" + text,
                                                               "severity": "high", "description": "d" + text}},
            "description": "desc" + text, "license": "MIT" + text, "tier": "free"}
os.makedirs(".socket", exist_ok=True)
json.dump({"patches": {
    "pkg:npm/left-pad@1.3.0": rec("a0000000-1111-4111-8111-000000000000", "package/index.js" + H, H),
    "pkg:npm/is-odd@3.0.1" + H: rec("a0000001-1111-4111-8111-000000000001", "package/index.js", ""),
}}, open(".socket/manifest.json", "w"), indent=2)

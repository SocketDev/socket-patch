#!/usr/bin/env python3
"""Print the diagnostics of one lint from a `cargo clippy --message-format=json` log.

usage: dump.py <clippy.json> <lint> [path-substring] [--msg]
One line per site: file:line: the source line (and the message with --msg).
"""
import json, sys

def sites(path):
    seen = set()
    for line in open(path):
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("reason") != "compiler-message":
            continue
        msg = m["message"]
        code = (msg.get("code") or {}).get("code")
        prim = [s for s in msg["spans"] if s.get("is_primary")]
        if not prim:
            continue
        s = prim[0]
        key = (code, s["file_name"], s["line_start"], s["column_start"])
        if key in seen:
            continue
        seen.add(key)
        text = s["text"][0]["text"].strip() if s.get("text") else ""
        yield code, s["file_name"], s["line_start"], text, msg["message"]

if __name__ == "__main__":
    log, lint = sys.argv[1], sys.argv[2]
    rest = [a for a in sys.argv[3:] if a != "--msg"]
    sub = rest[0] if rest else ""
    for code, f, ln, text, message in sorted(sites(log), key=lambda t: (t[1], t[2])):
        if code != lint or sub not in f:
            continue
        f = f.replace("crates/socket-patch-", "")
        out = f"{f}:{ln}: {text[:150]}"
        if "--msg" in sys.argv:
            out += f"    | {message[:110]}"
        print(out)

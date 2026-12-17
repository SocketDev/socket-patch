#!/usr/bin/env python3
"""Differential rows for the Grype config editor (`vex --grype-config`).

  grows.py gen <cases.json>            write the corpus
  grows.py cmp <cases.json> <editor.json> <oracle-bin> [entry]
                                       compare the editor's output with what
                                       a viper load (Grype's loader) reads

The editor's output comes from the scratch test `scratch_rows::rows` in
`vex/grype_config.rs` (GRYPE_CASES, GRYPE_OUT, GRYPE_ENTRY).
"""
import difflib
import itertools
import json
import subprocess
import sys
import tempfile

HEADS = {
    "none": "",
    "bom": "\ufeff",
    "start": "---\n",
    "comment": "# grype settings\n\n",
    "directive": "%YAML 1.2\n---\n",
    "scalar": "output: table\n",
    "bom_scalar": "\ufeffoutput: table\n",
    "ignore": "ignore:\n  - vulnerability: CVE-2008-4318\n    fix-state: unknown\n    package:\n      name: libcurl\n",
    "db": "db:\n  auto-update: true\n  cache-dir: /tmp/x\n",
    "block_scalar": "description: |\n  some text\n  vex-documents:\n    - fake.json\n",
    "nested_same": "search:\n  scope: squashed\n  vex-documents:\n    - nested.json\n",
    "quoted_key": "\"fail-on-severity\": 'high'  # gate\n",
    "multi_quoted": "note: \"multi\n  line\"\n",
    "flow_value": "exclude: [\"**/node_modules\", './vendor/**']\n",
    "anchor": "a: &anchor\n  x: 1\nb: *anchor\n",
    "empty_key": "empty:\n",
    "zero_list": "exclude:\n- a\n- b\n",
    "folded": "note: >-\n  folded\n  text\n\n",
}

KEYS = {
    "none": "",
    "other": "vex-documents:\n  - other.json\n",
    "ours": "vex-documents:\n  - socket.vex.json\n",
    "zero_dot": "vex-documents:\n- other.json\n- ./socket.vex.json\n",
    "flow_empty": "vex-documents: []\n",
    "flow_empty_comment": "vex-documents: [] # none yet\n",
    "null": "vex-documents:\n",
    "key_comment": "vex-documents: # docs\n  - other.json   # theirs\n",
    "dq_key": "\"vex-documents\":\n  - other.json\n",
    "sq_key_ours": "'vex-documents':\n  - 'socket.vex.json'\n",
    "space_colon": "vex-documents :\n  - other.json\n",
    "gaps": "vex-documents:\n\n  - other.json\n\n  # - old.json\n  - \"socket.vex.json\"\n",
    "deep_fold": "vex-documents:\n    - other.json\n    - sub/../socket.vex.json\n",
    "padded": "vex-documents:\n  - other.json\n  -   socket.vex.json   \n",
    "tilde": "vex-documents: ~\n",
    "null_word": "vex-documents: null\n",
    "flow_ours": "vex-documents: [socket.vex.json]\n",
    "twice": "vex-documents:\n  - socket.vex.json\n  - socket.vex.json\n",
    "sq_escape": "vex-documents:\n  - 'it''s.json'\n",
    "dq_escape": "vex-documents:\n  - \"a\\tb.json\"\n",
    "ours_comment": "vex-documents:\n  - socket.vex.json # ours\n",
    "hash_glued": "vex-documents:\n  - socket.vex.json#frag\n",
    "dq_ours_comment": "vex-documents:\n  - \"socket.vex.json\" # c\n",
    "dash_alone": "vex-documents:\n  -\n    socket.vex.json\n",
    "tag": "vex-documents:\n  - !!str socket.vex.json\n",
    "odd_comment": "vex-documents:\n  - socket.vex.json\n   # odd comment indent\n",
    "case": "vex-documents:\n  - Socket.Vex.json\n",
    "dq_dot": "vex-documents:\n  - \"./socket.vex.json\"\n",
    "upper_key": "VEX-DOCUMENTS:\n  - socket.vex.json\n",
    "colon_item": "vex-documents:\n  - socket.vex.json: x\n",
    "dq_unicode": "vex-documents:\n  - \"socket\\u002evex.json\"\n",
    "sq_then_text": "vex-documents:\n  - 'socket.vex.json' x\n",
    "plain_quote_mid": "vex-documents:\n  - socket.vex.json' # c\n",
    "trailing_colon": "vex-documents:\n  - socket.vex.json:\n",
    "multi_plain": "vex-documents:\n  - socket.vex\n    .json\n",
    "comma": "vex-documents:\n  - a.json,socket.vex.json\n",
    "dq_multi": "vex-documents:\n  - \"socket.vex.json\n    \"\n",
    "ours_then_blank_comment": "vex-documents:\n  - socket.vex.json\n\n# end of docs\n",
}

TAILS = {
    "none": "",
    "scalar": "output: json\n",
    "comment": "# trailing comment\n",
    "blanks": "\n\n",
    "end": "...\n",
    "list": "vex-add:\n  - affected\n",
    "unterminated": "output: json",
    "second_doc": "---\nother: doc\n",
    "nested": "db:\n  auto-update: false\n",
}


def cases():
    out = []
    for (h, head), (k, key), (t, tail) in itertools.product(
        HEADS.items(), KEYS.items(), TAILS.items()
    ):
        text = head + key + tail
        for eol in ("lf", "crlf"):
            body = text if eol == "lf" else text.replace("\n", "\r\n")
            out.append({"id": f"{h}/{k}/{t}/{eol}", "text": body})
            if body.endswith("\n") and t in ("none", "scalar"):
                cut = body[: -2 if eol == "crlf" else -1]
                out.append({"id": f"{h}/{k}/{t}/{eol}/cut", "text": cut})
    return out


def norm(path):
    path = path.replace("\\", "/")
    absolute = path.startswith("/")
    parts = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not absolute:
                parts.append("..")
        else:
            parts.append(seg)
    return ("/" if absolute else "") + "/".join(parts)


def oracle(binary, items):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(items, f)
    raw = subprocess.run([binary, f.name], capture_output=True, check=True).stdout
    return {o["id"]: o for o in json.loads(raw)}


def only_line_changes(before, after, kind):
    """Whether `after` is `before` with whole lines added (add) or removed
    (remove), allowing the two documented in-place changes: an inline `[]`
    dropped from the key line, and a terminator given to (or taken from) a
    last line that had none."""
    a = before.splitlines(keepends=True)
    b = after.splitlines(keepends=True)
    odd = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if tag == "insert" and kind == "add":
            continue
        if tag == "delete" and kind == "remove":
            continue
        old, new = "".join(a[i1:i2]), "".join(b[j1:j2])
        if kind == "add" and "[]" in old and old.replace("[]", "", 1).rstrip() == new.split("\n")[0].rstrip("\r").rstrip() and tag == "replace":
            continue
        if kind == "add" and new.startswith(old) and not old.endswith("\n"):
            continue  # the unterminated last line gained its terminator
        if kind == "remove" and old.startswith(new) and not new.endswith("\n"):
            continue  # the new last line lost its terminator
        odd.append((tag, old, new))
    return odd


def main():
    if sys.argv[1] == "gen":
        cs = cases()
        json.dump(cs, open(sys.argv[2], "w"))
        print(len(cs), "cases")
        return
    cs = {c["id"]: c["text"] for c in json.load(open(sys.argv[2]))}
    ed = {e["id"]: e for e in json.load(open(sys.argv[3]))}
    binary = sys.argv[4]
    entry = sys.argv[5] if len(sys.argv) > 5 else "socket.vex.json"
    before = oracle(binary, [{"id": i, "text": t} for i, t in cs.items()])
    after_items = []
    for i, e in ed.items():
        for op in ("add", "remove"):
            if e[op]["kind"] == "write":
                after_items.append({"id": f"{op}:{i}", "text": e[op]["text"]})
    after = oracle(binary, after_items)

    counts = {}
    findings = []

    def note(kind, i, why):
        findings.append((kind, i, why))

    for i, e in ed.items():
        b = before[i]
        loads = not b.get("err")
        listed = loads and any(norm(d) == norm(entry) for d in b["docs"])
        for op in ("add", "remove"):
            r = e[op]
            counts[(op, r["kind"], "loads" if loads else "broken")] = counts.get((op, r["kind"], "loads" if loads else "broken"), 0) + 1
            if r["kind"] == "write":
                a = after[f"{op}:{i}"]
                if a.get("err"):
                    note("WRITE_BREAKS" if loads else "write_into_broken", i, f"{op}: {a['err'][:120]}")
                    continue
                if not loads:
                    note("write_heals_broken", i, f"{op}: before: {b['err'][:100]}")
                    continue
                if a["rest"] != b["rest"]:
                    note("REST_CHANGED", i, op)
                want = (
                    b["docs"] + [entry]
                    if op == "add"
                    else [d for d in b["docs"] if norm(d) != norm(entry)]
                )
                if a["docs"] != want:
                    note("DOCS_WRONG", i, f"{op}: got {a['docs']} want {want}")
                if op == "add" and listed:
                    note("ADDED_TWICE", i, f"before {b['docs']}")
                odd = only_line_changes(cs[i], r["text"], op)
                if odd:
                    note("BYTES_CHANGED", i, f"{op}: {odd[:2]}")
            elif r["kind"] == "unchanged" and loads:
                if op == "add" and not listed:
                    note("FALSE_LISTED", i, f"viper reads {b['docs']}")
                if op == "remove" and listed:
                    note("STALE_KEPT", i, f"viper reads {b['docs']}")
            elif r["kind"] == "unchanged" and not loads:
                pass  # nothing written into a config Grype refuses
    for k in sorted(counts):
        print(k, counts[k])
    kinds = {}
    for kind, i, why in findings:
        kinds.setdefault(kind, []).append((i, why))
    for kind, rows in sorted(kinds.items()):
        print(f"\n== {kind}: {len(rows)}")
        seen = set()
        shown = 0
        for i, why in rows:
            key = (i.split("/")[1], why[:60])
            if key in seen:
                continue
            seen.add(key)
            print("  ", i, "|", why[:260])
            shown += 1
            if shown >= 25:
                print("   ...")
                break


main()

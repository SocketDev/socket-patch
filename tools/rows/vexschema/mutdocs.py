#!/usr/bin/env python3
"""Write spec-violating variants of a valid OpenVEX document, one file each.
usage: mutdocs.py <valid doc> <out dir>"""
import copy, json, sys
base = json.load(open(sys.argv[1])); out = sys.argv[2]
def w(name, f):
    d = copy.deepcopy(base); f(d); json.dump(d, open(f"{out}/{name}.json", "w"), indent=2)
s = lambda d: d["statements"][0]
w("00-valid", lambda d: None)
def m1(d): s(d)["status"] = "affected"; s(d).pop("justification"); s(d).pop("impact_statement")
w("01-affected-no-action", m1)
def m2(d): s(d).pop("justification"); s(d).pop("impact_statement")
w("02-not-affected-no-reason", m2)
def m3(d): s(d)["status"] = "patched"
w("03-unknown-status", m3)
w("04-no-context", lambda d: d.pop("@context"))
def m5(d): d["version"] = "1"
w("05-version-string", m5)
def m6(d): d["timestamp"] = "yesterday"
w("06-bad-timestamp", m6)
def m7(d): d["generator"] = "x"
w("07-unknown-top-key", m7)
def m8(d): d["statements"] = []
w("08-no-statements", m8)
def m9(d): s(d)["justification"] = "patched_by_socket"
w("09-unknown-justification", m9)
def m10(d): s(d)["products"][0].pop("@id")
w("10-product-no-id", m10)
def m11(d): s(d).pop("vulnerability")
w("11-no-vulnerability", m11)
def m12(d): s(d)["vulnerability"].pop("name")
w("12-vulnerability-no-name", m12)
def m13(d): d.pop("author")
w("13-no-author", m13)
def m14(d): d.pop("@id")
w("14-no-doc-id", m14)
def m15(d): s(d)["products"][0]["hashes"] = {"sha256": "ab"}
w("15-hash-key-sha256", m15)
def m16(d): d["version"] = 0
w("16-version-zero", m16)
def m17(d): s(d)["patch"] = "uuid"
w("17-unknown-statement-key", m17)

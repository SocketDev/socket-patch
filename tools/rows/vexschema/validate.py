#!/usr/bin/env python3
"""Validate OpenVEX documents against the official JSON schema.
usage: validate.py <schema.json> <doc.json>...   (prints one line per doc, then each error)"""
import json, sys
import jsonschema
schema = json.load(open(sys.argv[1]))
cls = jsonschema.validators.validator_for(schema)
v = cls(schema, format_checker=cls.FORMAT_CHECKER)
rc = 0
for path in sys.argv[2:]:
    try:
        doc = json.load(open(path))
    except Exception as e:
        print(f"{path}: UNREADABLE {e}"); rc = 1; continue
    errs = sorted(v.iter_errors(doc), key=lambda e: list(e.absolute_path))
    print(f"{path}: {'valid' if not errs else f'{len(errs)} error(s)'}")
    for e in errs:
        rc = 1
        print("   at /" + "/".join(str(p) for p in e.absolute_path) + ": " + e.message[:300])
sys.exit(rc)

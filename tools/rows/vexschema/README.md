# `vex` output against the official OpenVEX JSON schema (entry 12-25 17Z)

- The schema: `GOPATH=<dir> go mod download -json github.com/openvex/spec@main`
  unpacks the spec repository; `openvex_json_schema.json` is in its `Dir`
  (the `v0.2.0` tag has no schema file).
- The validator: `uv venv venv; uv pip install --python venv/bin/python
  'jsonschema[format-nongpl]'` (the `iri`, `uri` and `date-time` formats
  are only checked with those extras).
- `validate.py <schema> <doc>...`: one line per document, then each error.
- `names.sh <cli> <schema> <agent project>`: 20 spellings of the root
  `package.json` name and version, each through `vex --offline`; prints
  the product `@id` and the verdict. The project is one staged with
  `../stage.py` and applied; `names.sh` expects `venv/` and `validate.py`
  beside it.
- `mutdocs.py <valid doc> <out dir>`: 17 spec-violating variants of a
  valid document, to see what a consumer accepts.
- vexctl, the gate of `e2e_vex`: `GOBIN=<dir> go install
  github.com/openvex/vexctl@v0.3.0`, then `vexctl merge <doc>`.

12-25 on 585a105: every document is valid but for the product `@id` of a
root whose name has a space, `%`, `"`, `<`, a backslash or a control
character (`pkg:npm/My App@1.0.0` is no IRI). `vexctl merge` accepts all
of those, and 14 of the 17 broken variants.

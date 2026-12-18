# What pip's own requirements-file parser reads: one line per requirement.
import sys, re
from pip._internal.req.req_file import parse_requirements
from pip._internal.req.constructors import install_req_from_parsed_requirement
from pip._internal.network.session import PipSession
try:
    for pr in parse_requirements(sys.argv[1], session=PipSession()):
        ir = install_req_from_parsed_requirement(pr)
        name = ir.name
        spec = str(ir.req.specifier) if ir.req else ''
        url = (ir.link.url_without_fragment if ir.link else '') or ''
        url = re.sub(r'http://127\.0\.0\.1:\d+/patch/pypi/[^/]+/[^/]+/[0-9a-f-]+/[0-9a-f-]+/', 'PATCH/', url)
        extras = sorted(ir.extras)
        markers = str(ir.markers) if ir.markers else ''
        hashes = sorted(h for hs in (ir.hash_options or {}).values() for h in hs)
        print(f"{name} | spec={spec} | url={url} | extras={extras} | markers={markers} | hashes={len(hashes)} | constraint={pr.constraint} | from={pr.comes_from.split(' (line')[0].split('/')[-1]}")
except Exception as e:
    print("PIP ERROR:", type(e).__name__, str(e)[:300])

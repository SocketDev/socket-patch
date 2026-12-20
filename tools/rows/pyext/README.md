# A patched `.py` beside its compiled module

`row.sh <work-dir> <cli> compiled|pure [purl]`: real pydantic 1.10.12
from PyPI under Python 3.11 (uv). Its platform wheel ships each module as
`.py` and as an extension module, and Python imports the extension. The
record replaces `pydantic/networks.py` with the file of 1.10.13 (the fix
for GHSA-mr82-8j83-vxmv). The purl defaults to the pure wheel's record;
pass another to try the unqualified, the sdist's or the platform wheel's.

This is #2552 (filed 12-07). 12-20 01Z, on 585a105: unchanged, for all
four record spellings; the `pure` control loads the fix.

#!/bin/bash
# tv.sh <label> <project> [vex-file]: one `trivy fs` over <project>, as docs/usage.md runs it,
# and a one-line summary per finding: reported or suppressed, the package as Trivy names it,
# its PURL, the advisory. TRIVY=<binary> TRIVY_CACHE=<cache dir holding db/trivy.db>.
# The scan is offline (--skip-db-update --offline-scan); the exit is Trivy's with --exit-code 1.
L=$1; P=$2; V=${3:-}
OUT=$(mktemp)
( cd "$P" && "${TRIVY:?}" fs --cache-dir "${TRIVY_CACHE:?}" --skip-db-update --offline-scan --skip-java-db-update --skip-version-check --quiet \
    --scanners vuln --exit-code 1 --format json ${V:+--vex "$V" --show-suppressed} . > "$OUT" 2> "$OUT.err" ); rc=$?
python3 - "$OUT" "$L" "$rc" "${V:+vex}" <<'PY'
import json, sys
try: d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"  [{sys.argv[2]}] trivy exit {sys.argv[3]}; no JSON: {open(sys.argv[1]+'.err').read()[-400:]!r}"); sys.exit()
rows = []
for r in d.get("Results") or []:
    for v in r.get("Vulnerabilities") or []:
        rows.append(("REPORTED", r.get("Target"), v.get("PkgName"), v.get("InstalledVersion"), (v.get("PkgIdentifier") or {}).get("PURL"), v.get("VulnerabilityID"), ""))
    for m in r.get("ExperimentalModifiedFindings") or []:
        v = m.get("Finding") or {}
        rows.append(("suppressed", r.get("Target"), v.get("PkgName"), v.get("InstalledVersion"), (v.get("PkgIdentifier") or {}).get("PURL"), v.get("VulnerabilityID"), m.get("Status", "") + " by " + str(m.get("Source", ""))[-40:]))
want = [w for w in (sys.argv[5:] or [])]
print(f"  [{sys.argv[2]}] $ trivy fs {'--vex socket.vex.json --show-suppressed ' if sys.argv[4] else ''}.   exit {sys.argv[3]}; {sum(r[0]=='REPORTED' for r in rows)} reported, {sum(r[0]=='suppressed' for r in rows)} suppressed")
for r in sorted(set(rows)): print("      %-10s %s: %s %s  %s  %s  %s" % r)
PY
grep -i 'warn\|error' "$OUT.err" | cut -c1-300 | head -4 | sed 's/^/      trivy: /'
rm -f "$OUT" "$OUT.err"

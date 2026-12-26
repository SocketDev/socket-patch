#!/usr/bin/env python3
"""readrows.py <rows_home> <pm> <label>: one line per variant of what <label>'s binary answered, and
flags: a second scan that changed files again, a dry run or vex that changed files, a scan that
reports applied patches and changed nothing."""
import sys, json, os, collections
home, pm, label = sys.argv[1:4]
rep = json.load(open(os.path.join(home, 'work', pm, 'report.json')))
def parse(out):
    try: return json.loads(out)
    except Exception: return None
for name, res in rep.items():
    rec = res[label]; flags = []; cells = []
    prev = None
    for i, r in enumerate(rec):
        j = parse(r['stdout']) if r['step'].startswith(('scan', 'rollback')) else None
        cell = '%s=%d' % (r['step'].split()[0], r['code'])
        if j:
            acts = collections.Counter()
            for e in j.get('events', []):
                acts[e.get('action', '?') + ('/' + (e.get('errorCode') or (e.get('details') or {}).get('code') or '') if e.get('action') != 'applied' else ('+' if (e.get('details') or {}).get('pinChanged') else '='))] += 1
            warns = collections.Counter(w.get('code') for w in j.get('warnings', []))
            cell += ' %s {%s} w[%s]' % (j.get('status'), ', '.join('%s:%d' % kv for kv in sorted(acts.items())), ', '.join('%s:%d' % kv for kv in sorted(warns.items())))
            if j.get('error'): cell += ' err=' + j['error'].get('code', '')
            if r['step'] == 'scan --json':
                changed = (r['tree'] != prev) if prev is not None else (not r['same_as_start'])
                applied_new = sum(v for k, v in acts.items() if k == 'applied+')
                if i == 0 and applied_new and r['same_as_start']: flags.append('APPLIED-BUT-NO-CHANGE')
                if i == 0 and not applied_new and not r['same_as_start']: flags.append('CHANGED-WITHOUT-APPLIED')
                if i == 1 and changed: flags.append('SECOND-SCAN-WROTE')
                if i == 1 and applied_new: flags.append('SECOND-SCAN-PINCHANGED')
        if r['step'].startswith(('vex', 'scan --json --dry-run')) and prev is not None and r['tree'] != prev:
            flags.append(r['step'].split()[0] + ('-dry' if 'dry' in r['step'] else '') + '-WROTE')
        prev = r['tree']; cells.append(cell)
    print(('!! ' if flags else '   ') + name, '|', ' | '.join(cells), ('  <<< ' + ','.join(flags)) if flags else '')

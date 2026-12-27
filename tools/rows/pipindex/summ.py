import json, sys
t = sys.stdin.read()
i = t.find('{\n')
try:
    d = json.loads(t[i:])
except Exception:
    print('NOT JSON:', t[:300].replace('\n', ' | ')); sys.exit()
s = d.get('summary', {})
ev = [(e.get('action'), e.get('errorCode')) for e in d.get('events', [])]
w = [x.get('code') for x in d.get('warnings', []) if isinstance(x, dict)]
print('status=%s applied=%s skipped=%s failed=%s events=%s warnings=%s' % (d.get('status'), s.get('applied'), s.get('skipped'), s.get('failed'), ev, w))
for e in d.get('events', []):
    if e.get('action') in ('skipped', 'failed') and e.get('errorCode') != 'vendor_prebuilt_downloaded':
        print('               reason:', (e.get('reason') or '')[:400])

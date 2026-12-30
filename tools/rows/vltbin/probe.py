import json, sys, tarfile, io, urllib.request
for spec in sys.argv[1:]:
    name, _, ver = spec.rpartition('@')
    try:
        doc = json.load(urllib.request.urlopen(f"https://registry.npmjs.org/{name}/{ver}"))
        data = urllib.request.urlopen(doc['dist']['tarball']).read()
        tf = tarfile.open(fileobj=io.BytesIO(data), mode='r:gz')
        bins = doc.get('bin') or {}
        if isinstance(bins, str): bins = {name: bins}
        modes = {m.name: m.mode for m in tf.getmembers()}
        out = []
        for b, p in bins.items():
            p2 = 'package/' + p.lstrip('./')
            out.append(f"{b}:{p}:{oct(modes.get(p2, -1))}")
        scripts = {k: v for k, v in (doc.get('scripts') or {}).items() if k in ('install','preinstall','postinstall','prepare','preprepare','postprepare')}
        print(spec, out, 'scripts:', scripts, 'deps:', len(doc.get('dependencies') or {}))
    except Exception as e:
        print(spec, 'ERR', e)

import sys, tarfile, io, gzip, urllib.request, re
for spec in sys.argv[1:]:
    name, _, ver = spec.rpartition('@')
    try:
        data = urllib.request.urlopen(f"https://rubygems.org/downloads/{name}-{ver}.gem").read()
        outer = tarfile.open(fileobj=io.BytesIO(data))
        meta = gzip.decompress(outer.extractfile('metadata.gz').read()).decode('utf8', 'replace')
        m = re.search(r'^executables:\s*\n((?:- .*\n)*)', meta, re.M)
        exes = re.findall(r'- (.*)', m.group(1)) if m else []
        b = re.search(r'^bindir: (.*)$', meta, re.M); bindir = b.group(1).strip() if b else 'bin'
        ext = re.search(r'^extensions:\s*\n((?:- .*\n)*)', meta, re.M)
        inner = tarfile.open(fileobj=io.BytesIO(outer.extractfile('data.tar.gz').read()), mode='r:gz')
        modes = {mm.name: mm.mode for mm in inner.getmembers()}
        print(spec, [(e, oct(modes.get(f"{bindir}/{e}", -1))) for e in exes], 'ext:', bool(ext and ext.group(1).strip()))
    except Exception as e:
        print(spec, 'ERR', e)

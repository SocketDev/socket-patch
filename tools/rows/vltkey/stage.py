import hashlib, json, os, sys
root=sys.argv[1]
os.makedirs(root); os.chdir(root)
def gsha(b): return hashlib.sha256(b'blob %d\0'%len(b)+b).hexdigest()
PRIS=b"module.exports = 'pristine'\n"; PAT=b"module.exports = 'patched'\n"
TOKEN='s3cr3tT0kenValue123'
key=f'git~git_phttp_c++ci-user_c{TOKEN}@127.0.0.1_c18440+left-pad.git~v1.3.0'
os.makedirs('.socket/blobs'); os.makedirs('node_modules/left-pad'); os.makedirs(f'node_modules/.vlt/{key}/node_modules/left-pad')
for d in ['node_modules/left-pad', f'node_modules/.vlt/{key}/node_modules/left-pad']:
    open(d+'/package.json','wb').write(b'{"name":"left-pad","version":"1.3.0"}\n'); open(d+'/index.js','wb').write(PRIS)
open('package.json','w').write(json.dumps({"name":"consumer","version":"0.0.0","dependencies":{"left-pad":"1.3.0","lp":f"git+http://ci-user:{TOKEN}@127.0.0.1:18440/left-pad.git#v1.3.0"}},indent=2)+'\n')
open('vlt-lock.json','w').write('{\n  "lockfileVersion": 1,\n  "options": {},\n  "nodes": {\n    "%s": [0,"left-pad"],\n    "~npm~left-pad@1.3.0": [0,"left-pad","sha512-UPSTREAMupstreamUPSTREAMupstream==","https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"]\n  },\n  "edges": {\n    "file~_d left-pad": "prod 1.3.0 ~npm~left-pad@1.3.0",\n    "file~_d lp": "prod git+http://ci-user:%s@127.0.0.1:18440/left-pad.git#v1.3.0 %s"\n  }\n}\n'%(key,TOKEN,key))
rec={"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","exportedAt":"2026-01-01T00:00:00Z","publishedAt":"Fri, 27 Mar 2026 00:00:00 GMT","files":{"package/index.js":{"beforeHash":gsha(PRIS),"afterHash":gsha(PAT)}},"vulnerabilities":{"GHSA-vlth-aaaa-bbbb":{"cves":["CVE-2026-4242"],"summary":"s","severity":"high","description":"d"}},"description":"p","license":"MIT","tier":"free"}
open('.socket/manifest.json','w').write(json.dumps({"patches":{"pkg:npm/left-pad@1.3.0":rec}}))
open('.socket/blobs/'+gsha(PAT),'wb').write(PAT); open('.socket/blobs/'+gsha(PRIS),'wb').write(PRIS)

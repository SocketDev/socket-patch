import os,re,sys,subprocess
repo=sys.argv[1]
files=subprocess.check_output(['git','-C',repo,'ls-files','crates/*/src/**/*.rs','crates/*/src/*.rs'],text=True).split()
ent=sorted(os.listdir('entries/refactor'))
ent=[e for e in ent if e.endswith('.md')]
texts={e:open('entries/refactor/'+e,errors='replace').read() for e in ent}
# only the "Areas examined" section
areas={}
for e,t in texts.items():
    m=re.search(r'### Areas examined(.*?)(\n### |\Z)',t,re.S)
    areas[e]=m.group(1) if m else ''
rows=[]
for f in files:
    base=os.path.basename(f)
    if base in('mod.rs','tests.rs','lib.rs','main.rs'):
        key='/'.join(f.split('/')[-2:])
    else: key=base
    last=None;n=0
    for e in ent:
        if key in areas[e]:
            last=e;n+=1
    lines=sum(1 for _ in open(os.path.join(repo,f),errors='replace'))
    rows.append((last or '00000000',n,lines,f))
rows.sort()
for r in rows[:70]:
    print(r[0][:13],r[1],r[2],r[3])

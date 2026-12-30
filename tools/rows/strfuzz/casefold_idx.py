import re,sys,os
roots=["crates/socket-patch-core/src","crates/socket-patch-cli/src"]
for root in roots:
    for d,_,fs in os.walk(root):
        for f in fs:
            if not f.endswith(".rs"): continue
            p=os.path.join(d,f)
            L=open(p,encoding="utf-8").read().split("\n")
            for i,l in enumerate(L):
                m=re.search(r'let\s+(?:mut\s+)?(\w+)\s*(?::[^=]+)?=\s*(.*)\.(to_lowercase|to_uppercase|to_ascii_lowercase|to_ascii_uppercase)\(\)',l)
                if not m: continue
                var=m.group(1)
                # look ahead 40 lines for var.find / var.rfind / var.len() / var.char_indices / var.match_indices and then a slice of something else
                win=L[i+1:i+45]
                hits=[(i+2+j,w) for j,w in enumerate(win) if re.search(r'\b'+re.escape(var)+r'\.(find|rfind|match_indices|char_indices|len|bytes|as_bytes|rmatch_indices|split_at)\b',w)]
                if hits:
                    print(f"{p}:{i+1}: {l.strip()}  [{m.group(3)}]")
                    for n,w in hits[:6]:
                        print(f"      {n}: {w.strip()}")

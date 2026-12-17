# Compare Rewrap findings with the independent text search.  python3 scripts/crosscheck.py [workdir]
# Run scripts/aggregate.py first: it writes allfindings.json.
import json,re,collections,random
import sys
O=sys.argv[1] if len(sys.argv)>1 else "work"
F=json.load(open(O+"/allfindings.json"))
lines=collections.defaultdict(set); files=collections.defaultdict(set)
for f in F:
    files[f["repo"]].add(f["loc"])
    for m in re.finditer(r'line (\d+)',f["detail"] or ""): lines[(f["repo"],f["loc"])].add(int(m.group(1)))
man=[l.rstrip("\n").split("\t") for l in open(O+"/manifest.tsv")]
tot=hitline=hitfile=0; miss=[]; perkind=collections.Counter(); perkindhit=collections.Counter()
for lang,repo,sha,*_ in man:
    name=repo.replace("/","__")
    for l in open(f"{O}/out/{name}.grep.tsv"):
        p,ln,call=l.rstrip("\n").split(":",2); ln=int(ln)
        k=re.sub(r'\(.*','',call); tot+=1; perkind[k]+=1
        if ln in lines.get((repo,p),()): hitline+=1; perkindhit[k]+=1
        elif p in files[repo]: hitfile+=1; perkindhit[k]+=1
        else: miss.append((lang,repo,sha,p,ln,call))
print(f"baseline call sites: {tot}; found by Rewrap at that line: {hitline}; same file, other line: {hitfile}; missed: {len(miss)}  => recall {100*(hitline+hitfile)/tot:.1f}%")
for k,v in perkind.most_common(25): print(f"  {k:40s} {perkindhit[k]}/{v}")
json.dump(miss,open(O+"/recall_misses.json","w"))
c=collections.Counter(m[5].split('(')[0] for m in miss); print("missed by call:",c.most_common(15))

# Aggregate scan results by language.  python3 scripts/aggregate.py [workdir]
import json,os,re,sys,collections,csv
import os
O=sys.argv[1] if len(sys.argv)>1 else "work"
TEST=re.compile(r'(^|/)[^/]*(test|spec|fixture|example|mock|benchmark|sample|demo)[^/]*(/|$)|(^|/)(debug|testkey)[^/]*\.(keystore|jks)$|_test\.go$|\.(test|spec)\.[jt]sx?$|(^|/)e2e(/|$)',re.I)
VEND=re.compile(r'(^|/)(third_party|third-party|thirdparty|external|deps|vendored)(/|$)',re.I)
PQ=re.compile(r'ML-?KEM|ML-?DSA|SLH-?DSA|MLKEM|Kyber|Dilithium',re.I)
WEAK=re.compile(r'^(MD5|SHA-?1|DES|3DES|RC4|RC2|Blowfish)',re.I)
def rel(p,name): return p.split(name+"/",1)[-1]
rows=[]; allf=[]
man={l.split("\t")[1]:l.rstrip("\n").split("\t") for l in open(O+"/manifest.tsv")}
for repo,m in man.items():
    lang,sha=m[0],m[2]; files=0; name=repo.replace("/","__")
    j=json.load(open(f"{O}/out/{name}.json")); F=j.get("findings") or []
    r=dict(lang=lang,repo=repo,sha=sha,files=files,findings=len(F),qv_prod=0,qv_test=0,pq=0,weak=0,keys_prod=0,keys_test=0,qv_algs=collections.Counter())
    for f in F:
        loc=rel(f["location"].split("!")[0],name); t=bool(TEST.search(loc)) or bool(VEND.search(loc))
        algs=f.get("algorithms") or []
        qv=[a for a in algs if a.get("quantum_vulnerable") and a.get("kind") in ("asymmetric","signature","unknown")]
        pq=[a for a in algs if PQ.search(a.get("name",""))]
        weak=[a for a in algs if WEAK.search(a.get("name",""))]
        iskey=f["format"] in ("Private key","OpenSSH private key","PKCS#12 keystore","PuTTY private key","Java keystore") 
        if qv: r["qv_test" if t else "qv_prod"]+=1; [r["qv_algs"].update([re.split(r'[- (]',a["name"])[0]]) for a in qv]
        if pq: r["pq"]+=1
        if weak and not qv: r["weak"]+=1
        if iskey: r["keys_test" if t else "keys_prod"]+=1
        allf.append(dict(repo=repo,lang=lang,loc=loc,test=t,format=f["format"],risk=f["risk"],qv=bool(qv),pq=bool(pq),algs=[a["name"] for a in algs],detail=f.get("detail","")))
    rows.append(r)
json.dump(allf,open(O+"/allfindings.json","w"))
def pct(a,b): return f"{a}/{b} ({100*a/b:.0f}%)" if b else "-"
for lang in ("go","python","java","javascript","ALL"):
    R=[r for r in rows if lang=="ALL" or r["lang"]==lang]; n=len(R)
    print(lang, "projects",n,
      "| QV public-key in non-test code:",pct(sum(1 for r in R if r["qv_prod"]),n),
      "| QV only in tests:",pct(sum(1 for r in R if not r["qv_prod"] and r["qv_test"]),n),
      "| post-quantum present:",pct(sum(1 for r in R if r["pq"]),n),
      "| key files (non-test):",pct(sum(1 for r in R if r["keys_prod"]),n))
alg=collections.Counter()
for r in rows: alg.update(r["qv_algs"])
print("QV algorithm families (finding counts):",alg.most_common(10))

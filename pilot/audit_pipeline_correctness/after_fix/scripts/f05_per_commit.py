"""For each JAR called affected by a signature built from several commits: what do the methods of each single commit show?"""
import sys,json,glob,sqlite3,collections; sys.path.insert(0,'/tmp/sbom_fix')
from pathlib import Path; from sbom_recovery import ondemand as O
F={}
def forms(w):
    for d in (['dev'] if w=='dev' else [f'rh/{i}' for i in range(4)]):
        c=sqlite3.connect(f'file:{d}/forms_cache.db?mode=ro',uri=True)
        for ga,cve,meta,form in c.execute("select ga,cve,meta_json,form_json from resolved_forms where status='resolved'"): yield d,ga,cve,json.loads(meta),json.loads(form)
for w in('dev','rh'):
    res=collections.defaultdict(list)
    for f in glob.glob(f'out/f05/{w}_*.json'):
        for r in json.load(open(f)): res[r['ga'],r['cve']].append(r)
    for d,ga,cve,meta,form in forms(w):
        urls=meta['commit_urls']
        if len(urls)<2 or not any(r['state']=='affected' for r in res[ga,cve]): continue
        V=O.OnDemandMethodVerifier(Path(d),osv_zip=None,seed_forms_path=None,online=True)
        adv_refs={}
        for u in urls:
            refs=O.extract_commit_refs({'references':[{'type':'FIX','url':u}]}); t=None
            for c in refs: t=V._touched_methods(c) if t is None else t
            adv_refs[u]={(m['class'].rsplit('/',1)[-1],m['method']) for m in t or []}
        keys={k for k in set(form['forms'])|set(form['norm_forms'])}
        for r in res[ga,cve]:
            if r['state']!='affected': continue
            st=collections.defaultdict(list)
            for cp,k,l,x in r['meth']: st[tuple(k.split('#')[:2])].append(x+('~' if l=='triplet' else ''))
            miss={tuple(k.split('#')[:2]) for k,v,fx in r['miss'] if fx}
            rows=[]
            for u,ms in adv_refs.items():
                sig={m for m in ms if any(k.startswith('#'.join(m)+'#') for k in keys)}
                cnt=collections.Counter(x for m in sig for x in st.get(m,[])); nf=sum(m in miss and m not in st for m in sig)
                rows.append((u.rsplit('/',2)[-2][0]+u.rsplit('/',1)[-1][:7],dict(cnt),f'absent={nf}' if nf else ''))
            whole=[x for x in rows if x[1] and all(k.startswith('fixed') for k in x[1]) and not x[2]]
            print('**' if whole else '  ',w,cve,ga.split(':')[1],r['ver'],r['label'],r['role'] or r['grp'],r['rule'].replace('R1_ANY_COPY_VULNERABLE_',''),*(rows if whole or r['label'] in('not_vulnerable','patched') else [x[1] for x in rows][:6]))

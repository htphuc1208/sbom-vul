import sqlite3,json,glob,collections
lock=json.load(open('/home/phucht/project/recovery_sbom2/pilot/results/exploit_labels_lock.json')); print({k:(len(v) if hasattr(v,'__len__') and not isinstance(v,str) else v) for k,v in lock.items()})
L=set(lock['test_cves'])
seen={}
for d in glob.glob('/tmp/sbom_audit/db/*.db'):
    for ga,cve,st,det,meta,fj in sqlite3.connect(d).execute('select ga,cve,status,detail,meta_json,form_json from resolved_forms'):
        if cve in L or not fj or fj=='null': continue
        f=json.loads(fj); m=json.loads(meta or '{}')
        if not f: continue
        k=(ga,cve); rv=m.get('resolver_version',f.get('resolver_version',0)) or 0
        if k not in seen or rv>seen[k][0]: seen[k]=(rv,f,m,st)
print('distinct non-locked signatures',len(seen), 'resolver versions',collections.Counter(v[0] for v in seen.values()))
tot=rawdiff=normgone=0; nm=collections.Counter(); cves=0; allgone=0; ex=[]
for (ga,cve),(rv,f,m,st) in seen.items():
    keys=f.get('forms',{}); nk=f.get('norm_forms',{})
    both=[k for k,v in keys.items() if v['vuln'] and v['fixed']]
    gone=[k for k in both if k not in nk]
    tot+=len(keys); rawdiff+=len(both); normgone+=len(gone)
    nm[min(len(nk),10)]+=1
    if gone: cves+=1; ex.append((ga,cve,len(gone),len(both),gone[:2]))
    if both and not nk: allgone+=1
print('touched-method keys',tot,'both-sides raw-diff',rawdiff,'of which norm-equal',normgone,'in',cves,'CVEs; signatures with raw diffs but NO norm form',allgone)
print('changed methods per signature (10=10+)',sorted(nm.items())); import statistics
n=[len(f.get('norm_forms',{})) for _,f,_,_ in seen.values()]; print('median',statistics.median(n),'>=2:',sum(x>=2 for x in n),'of',len(n))
for e in ex[:25]: print(e)

"""Build all signatures again with the new resolver, into a fresh signature database next to the cached downloads. usage: resolve.py dev|redhat SHARD N"""
import sys,json,csv,time; sys.path.insert(0,'/tmp/sbom_fix')
from pathlib import Path; from sbom_recovery import ondemand as O
which,sh,n=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]); R=Path('/home/phucht/project/recovery_sbom2'); D=Path('/tmp/sbom_fix_data'); L=set(json.load(open(R/'pilot/results/exploit_labels_lock.json'))['test_cves'])
if which=='dev': rows=[(r['group']+':'+r['artifact'],r['cve'],r['version']) for r in csv.DictReader(open(R/'pilot/results/exploit_test_cases.csv')) if r['split']=='dev']; osv='/tmp/sbom_audit/osv/all.zip'; cache=lambda ga:D/'dev'
else:
    q=list(csv.DictReader(open(R/'pilot/results/redhat_backport_scored.csv')))+[r for r in csv.DictReader(open(R/'pilot/results/redhat_random_scored.csv')) if r['verdict'] in('patched','unpatched')]
    gas=sorted({r['ga'] for r in q}); rows=[(r['ga'],r['cve'],r['redhat_version']) for r in q]; osv='/tmp/sbom_audit/osv_rh/all.zip'; cache=lambda ga:D/f'rh/{gas.index(ga)%4}'
first={}
for ga,cve,v in rows: first.setdefault((ga,cve),v)      # same order as the recorded runs: the first JAR decides the branches
V={}; done=0; t=time.time()
for i,((ga,cve),ver) in enumerate(sorted(first.items())):
    if cve in L or i%n!=sh: continue
    c=cache(ga)
    if c not in V: V[c]=O.OnDemandMethodVerifier(c,osv_zip=Path(osv),online=True); 
    V[c].resolve_form(ga,cve,installed_version=ver); done+=1
print(which,sh,done,round(time.time()-t),'s')

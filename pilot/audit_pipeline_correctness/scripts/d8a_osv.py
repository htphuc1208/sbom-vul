import zipfile,json,collections,sys
sys.path.insert(0,'/tmp/sbom_audit/snap')
from sbom_recovery import ondemand as O
from sbom_recovery.method_evidence import version_key
z=zipfile.ZipFile('/tmp/sbom_audit/osv/all.zip'); n=nc=0; k=collections.Counter(); br=collections.Counter(); wd=0; bad=0; ck=0; badadv=set(); ex=[]
for name in z.namelist():
    a=json.loads(z.read(name)); n+=1; wd+=bool(a.get('withdrawn'))
    cs=O.extract_commit_refs(a); k[min(len(cs),4)]+=1
    gas={e['package']['name'] for e in a.get('affected',[]) if e.get('package',{}).get('ecosystem')=='Maven'}
    ent=collections.Counter(e['package']['name'] for e in a.get('affected',[]) if e.get('package',{}).get('ecosystem')=='Maven')
    br[min(max(ent.values(),default=0),4)]+=1
    for e in a.get('affected',[]):
        ga=e.get('package',{}).get('name'); vs=e.get('versions') or []
        if not vs or not e.get('ranges'): continue
        only=dict(affected=[{**e,'versions':[]}]);
        for r in e['ranges']:
            for ev in r.get('events',[]):
                if 'fixed' in ev:
                    ck+=1
                    if O.advisory_affects_version(only,ga,ev['fixed']): bad+=1; badadv.add(a['id'])
        for v in vs:
            ck+=1
            if not O.advisory_affects_version(only,ga,v): bad+=1; badadv.add(a['id']); ex.append((a['id'],ga,v,[r['events'] for r in e['ranges']][:1])) if len(ex)<12 else None
print('advisories',n,'withdrawn still in snapshot',wd); print('commit refs per advisory (4=4+)',sorted(k.items())); print('affected entries of one library per advisory (4=4+)',sorted(br.items()))
print('range-vs-explicit version disagreements',bad,'of',ck,'in',len(badadv),'advisories'); [print('  ',x) for x in ex]

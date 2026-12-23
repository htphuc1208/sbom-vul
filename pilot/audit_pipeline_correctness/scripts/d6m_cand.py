"""CVE candidate discovery vs oracle version. usage: shard n budget_seconds"""
from common import *
import json,random,time,collections
sh,n,B=int(sys.argv[1]),int(sys.argv[2]),float(sys.argv[3]); R='/home/phucht/project/recovery_sbom2/'
from sbom_recovery.matcher import SQLiteReferenceIndex
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.ondemand import OSVCatalog,advisory_affects_version
from sbom_recovery import ondemand as O
from sbom_recovery.method_evidence import version_key
L=set(json.load(open(R+'pilot/results/exploit_labels_lock.json'))['test_cves'])
J=json.load(open('/tmp/sbom_audit/jars.json')); I=SQLiteReferenceIndex(Path('/tmp/sbom_audit/sc/norm_watchlist_prod.db'))
osv=Path(f'/tmp/sbom_audit/osv/m{sh}/all.zip'); osv.parent.mkdir(exist_ok=True); shutil.copy('/tmp/sbom_audit/osv/all.zip',osv)
C=OSVCatalog(osv,online=False)
dbv=collections.defaultdict(set)
for r in I.refs.values(): dbv[r['ga']].add(r['version'])
rnd=random.Random(20261223); jobs=[]
for ga in sorted(J):
    if ga not in dbv: continue
    vs=sorted(J[ga]); rnd.shuffle(vs)
    for v in vs[:6]: jobs.append((ga,v))
jobs=[x for x in jobs if x[1] not in dbv[x[0]]]; rnd.shuffle(jobs); total=len(jobs); jobs=jobs[sh::n]
cveid=lambda a: next((x for x in a.get('aliases') or [] if x.startswith('CVE-')),a['id'])
def explicit(a,ga,v):
    for e in a.get('affected') or []:
        if (e.get('package') or {}).get('name')==ga and v in (e.get('versions') or []): return True
    return False
adv={}; out=[]; t0=time.time(); done=0
for ga,v in jobs:
    if time.time()-t0>B: break
    done+=1
    if ga not in adv:
        adv[ga]=[a for a in C.get_advisories_for_ga(ga) if cveid(a) not in L and not a.get('withdrawn')]
    A=adv[ga]
    if not A: continue
    try: p=analyze_jar(Path(J[ga][v]),inspect_nested=True)
    except Exception as e: out.append(dict(ga=ga,v=v,err=repr(e)[:100])); continue
    rec=I.match_origin_aware(p.informative_hashes,query_hash_to_names=p.hash_to_names) if p.informative_hashes else []
    m=next((c for c in rec if c.ga==ga),None)
    pub=sorted({x for a in A for e in a['affected'] if (e.get('package') or {}).get('name')==ga for x in e.get('versions') or []}|dbv[ga]|set(J[ga]),key=version_key)
    aff=lambda x:{cveid(a) for a in A if explicit(a,ga,x) or advisory_affects_version(a,ga,x)}
    orc=aff(v); o=dict(ga=ga,v=v,indb=v in dbv[ga],ndb=len(dbv[ga]),oracle=len(orc),lib=len({cveid(a) for a in A}),found=bool(m),others=[c.ga for c in rec if c.ga!=ga][:8],inf=len(p.informative_hashes))
    if m:
        cv=m.candidate_versions; cli=set().union(*map(aff,cv)); 
        d=sorted(dbv[ga],key=version_key); lo=min(d.index(x) for x in cv); hi=max(d.index(x) for x in cv)
        lov=version_key(d[lo-1]) if lo>0 else (); hiv=version_key(d[hi+1]) if hi+1<len(d) else None
        br=[x for x in pub if version_key(x)>lov and (hiv is None or version_key(x)<hiv)] if True else []
        brk=set().union(*map(aff,br)) if br else set()
        o|=dict(cand=cv,certain=m.certain_in_db,cont=m.containment,conf=m.confidence_score,correct=v in cv,exact=cv==[v],tie=len(cv),cli=len(cli),cli_hit=len(cli&orc),brk=len(brk),brk_hit=len(brk&orc),missed=sorted(orc-cli)[:6],newer=all(version_key(x)>version_key(v) for x in cv),older=all(version_key(x)<version_key(v) for x in cv))
    out.append(o)
json.dump(dict(total=total,done=done,rows=out),open(f'/tmp/sbom_audit/d6m_{sh}.json','w')); print(sh,'jobs',len(jobs),'done',done,'rows',len(out),round(time.time()-t0))

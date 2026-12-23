"""Scenarios A-F through the real `scan-image` command. True version 1.4; real CVEs: X1, X2."""
from common import *
import json,os
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.matcher import ReferenceEntry,ReferenceIndex
W=Path('/tmp/sbom_fix_data/fx/d15'); shutil.rmtree(W,True); W.mkdir(parents=True)
N=['Parser','Reader','Writer','Config','Client','Server','Session','Request','Response','Header','Cookie','Filter','Router','Buffer','Stream','Encoder','Decoder','Socket','Channel','Timer']
def src(ver,pkg='org.example.library'):
    m=int(ver.split('.')[1]); out={}
    for i,n in enumerate(N):
        k=i+2 if i!=m else 100+m    # each release rewrites one class
        out[pkg.replace('.','/')+'/'+n]=f'package {pkg}; public class {n} {{ int value; public int run(int a){{ int s=0; for(int i=0;i<a;i++) s+=i*{k}; return s; }} public String name(){{ return "{n}-{k}"; }} }}'
    return out
J={v:jar(compile_(src(v),W/('c'+v)),W/f'library-{v}.jar') for v in('1.1','1.3','1.4','1.6','1.8')}
P={v:analyze_jar(j) for v,j in J.items()}
def db(name,items):
    e=[ReferenceEntry(group=g,artifact='library',version=v,unqualified_hashes=P[v].norm_hashes,hash_to_pkg=P[v].hash_to_pkg,jar_sha256=f'{g}{v}',informative_hashes=P[v].informative_hashes) for g,v in items]
    p=W/f'{name}.db'; ReferenceIndex(e).save_sqlite(p); return p
def adv(i,a,f,g='org.example'): return {'id':f'GHSA-{i}','aliases':[f'CVE-2099-{i}'],'affected':[{'package':{'ecosystem':'Maven','name':f'{g}:library'},'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':a},{'fixed':f}]}],'versions':[]}],'references':[]}
A=[adv('0001','1.0','1.5'),adv('0002','1.3','1.7'),adv('0003','1.6','1.9'),adv('0004','1.0','1.2')]; real={'CVE-2099-0001','CVE-2099-0002'}
with zipfile.ZipFile(W/'all.zip','w') as z: [z.writestr(a['id']+'.json',json.dumps(a)) for a in A]
root=W/'root'; root.mkdir(); jar(W/'c1.4/cls',root/'app.jar')
G='org.example'
for t,items in (('control: 1.4 in DB',[(G,'1.4'),(G,'1.8')]),('A only newer (1.6, 1.8)',[(G,'1.6'),(G,'1.8')]),('B only older (1.1)',[(G,'1.1')]),('C tie 1.3 and 1.6',[(G,'1.3'),(G,'1.6')]),('E fork + original, both 1.4',[(G,'1.4'),('org.fork','1.4')]),('E2 only the fork is known',[('org.fork','1.4')]),('F library unknown',[('com.other','1.8')] if False else [])):
    if not items:
        c=compile_({'com/other/'+n:s.replace('org.example.library','com.other').replace('s+=','s-=').replace('+"','') for n,s in ((k.rsplit('/',1)[-1],v) for k,v in src('1.8').items())},W/'co'); p=analyze_jar(jar(c,W/'other.jar')); e=[ReferenceEntry(group='com.other',artifact='other',version='1',unqualified_hashes=p.norm_hashes,hash_to_pkg=p.hash_to_pkg,jar_sha256='x',informative_hashes=p.informative_hashes)]; d=W/'F.db'; ReferenceIndex(e).save_sqlite(d)
    else: d=db(t.split()[0].strip(':'),items)
    o=W/('o_'+t.split()[0].strip(':')); r=subprocess.run([sys.executable,'-B','-m','sbom_recovery.cli','scan-image',str(root),'--watchlist',str(d),'--osv-zip',str(W/'all.zip'),'--cache-dir',str(W/'cache'),'--offline','--no-reachability','--emit-dir',str(o),'--json','--fail-on-affected'],capture_output=True,text=True,env={**os.environ,'PYTHONPATH':SNAP},cwd=W)
    rep=json.loads((o/'image-audit-report.json').read_text()) if (o/'image-audit-report.json').exists() else {}
    cv={v['cve'] for v in rep.get('verified_cves',[])}; print(f"{t:28} exit {r.returncode} comps {[(a['ga'],a['candidate_versions']) for x in rep.get('archives',[]) for a in x['recovered']]} | candidates {sorted(c[-4:] for c in cv)} | real found {len(cv&real)}/2 extra {len(cv-real)} | states {rep.get('cve_proof_counts')} | archives in report {len(rep.get('archives',[]))} of {rep.get('extraction',{}).get('unique_archives_scanned')}{' ERR '+r.stderr[-200:] if r.returncode else ''}")

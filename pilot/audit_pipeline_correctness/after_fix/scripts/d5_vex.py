"""End-to-end: real CLI -> real Trivy/Grype/OSV-Scanner. usage d5_vex.py S1|S2|S3|S4"""
from common import *
import json,os,sys
S=sys.argv[1]; R='/home/phucht/project/recovery_sbom2/'; J=R+'pilot/work/scaling/jars/'; RT=R+'.studio-data/runtime/'
W=Path('/tmp/sbom_fix_data/fx/d5')/S; shutil.rmtree(W,True); (W/'t').mkdir(parents=True)
ct=J+'org.apache.commons__commons-text__%s.jar'; io_=J+'commons-io__commons-io__2.11.0.jar'
def merge(base,fixed,dst,names,strip=False):
    "same-version rebuild that carries the fix: take `names` classes from the fixed release"
    a,b=zipfile.ZipFile(base),zipfile.ZipFile(fixed)
    with zipfile.ZipFile(dst,'w') as z:
        seen=set()
        for n in a.namelist():
            if strip and (n.startswith('META-INF') ): continue
            src=b if any(k in n for k in names) and n in b.namelist() else a
            z.writestr(n,src.read(n)); seen.add(n)
        for n in b.namelist():
            if n not in seen and n.endswith('.class') and any(k in n for k in names): z.writestr(n,b.read(n))
K=('StringSubstitutor','StringLookupFactory','InterpolatorStringLookup','DefaultStringLookup')
GA='org.apache.commons:commons-text'; CVE='CVE-2022-42889'
if S=='S1':   # verify a directory: vulnerable library + unrelated JAR
    shutil.copy(ct%'1.9',W/'t/app-lib-commons-text-1.9.jar'); shutil.copy(io_,W/'t/commons-io-2.11.0.jar')
if S=='S1r': shutil.copy(ct%'1.9',W/'t/z-commons-text-1.9.jar'); shutil.copy(io_,W/'t/commons-io-2.11.0.jar')
if S=='S5': merge(ct%'1.9',ct%'1.10.0',W/'t/commons-text-1.9.jar',K)
if S=='S2r':
    for d in('app1','app2'): (W/'t'/d).mkdir()
    merge(ct%'1.9',ct%'1.10.0',W/'t/app1/commons-text-1.9.jar',K); merge(ct%'1.9',ct%'1.9',W/'t/app2/commons-text-1.9.jar',())
if S in('S2','S3','S4'):
    for d in('app1','app2'): (W/'t'/d).mkdir()
    st=S!='S2'
    merge(ct%'1.9',ct%'1.9',W/'t/app1/commons-text-1.9.jar',(),st); merge(ct%'1.9',ct%'1.10.0',W/'t/app2/commons-text-1.9.jar',K,st)
env={**os.environ,'PYTHONPATH':SNAP}
py=sys.executable; out=W/'out'; cache=W/'cache'
base=['--seed-forms','/tmp/sbom_audit/sc/method_forms.json','--osv-zip','/tmp/sbom_audit/osv/all.zip','--cache-dir',str(cache),'--offline','--no-reachability','--emit-dir',str(out),'--json']
if S in('S1','S1r','S2','S2r','S5'): cmd=[py,'-B','-m','sbom_recovery.cli','verify',str(W/'t'),'--cve',f'{GA}:1.9:{CVE}',*base]
else: cmd=[py,'-B','-m','sbom_recovery.cli','scan-image',str(W/'t'),'--watchlist','/tmp/sbom_audit/sc/norm_watchlist_prod.db',*(['--verify-all-cves'] if S=='S4' else []),*base]
r=subprocess.run(cmd,capture_output=True,text=True,cwd=W,env=env); print('exit',r.returncode,r.stderr[-300:])
(W/'cli.json').write_text(r.stdout)
try:
    d=json.loads(r.stdout[r.stdout.index('{'):])
    for v in d.get('verified_cves') or []: print('  verdict',v['container_paths'],v['ga'],v['candidate_versions'],v['cve'],v['state'],v['evidence_tier'],v['detail'][:90])
    for v in d.get('results') or d.get('records') or d.get('verdicts') or []: print('  verdict',json.dumps(v)[:260])
    if S in('S3','S4'): print('  archives',[(a['container_paths'],[(c['ga'],c['candidate_versions']) for c in a.get('recovered',[])]) for a in d['archives']])
except Exception as e: print('parse',e,r.stdout[:600])
fs={p.name:p for p in out.glob('*')} if out.exists() else {}; print('  files',sorted(fs))
sb=next((p for n,p in fs.items() if 'cdx' in n and 'vex' not in n),None); cv=next((p for n,p in fs.items() if 'cdx' in n and 'vex' in n),None); ov=next((p for n,p in fs.items() if 'openvex' in n),None); tm=next((p for n,p in fs.items() if n.endswith('toml')),None)
if sb:
    s=json.load(open(sb)); print('  SBOM comps',[c['purl'] for c in s['components']],'embedded',[(v['id'],v['analysis']['state']) for v in s.get('vulnerabilities',[]) if v['id'].startswith('CVE')])
    if cv: print('  CDX-VEX',[(v['id'],v['analysis']['state'],v['analysis'].get('justification')) for v in json.load(open(cv))['vulnerabilities']])
    if ov: print('  OpenVEX',[(v['vulnerability']['name'],v['status'],v.get('justification')) for v in json.load(open(ov))['statements']])
    if tm: print('  toml',tm.read_text()[:300].replace('\n',' / '))
    def trivy(vex=None):
        c=[RT+'trivy','sbom','--cache-dir','/tmp/sbom_audit/sc/trivy','--skip-db-update','--skip-java-db-update','--offline-scan','--format','json','--quiet',*(['--vex',str(vex)] if vex else []),str(sb)]
        q=subprocess.run(c,capture_output=True,text=True,cwd=W); 
        if q.returncode: return q.stderr[-300:]
        return sorted({v['VulnerabilityID'] for x in json.loads(q.stdout).get('Results',[]) for v in x.get('Vulnerabilities',[]) if 'commons-text' in v['PkgName']})
    def grype(vex=None):
        e={**os.environ,'GRYPE_DB_CACHE_DIR':'/tmp/sbom_audit/sc/grype','GRYPE_DB_AUTO_UPDATE':'false','GRYPE_CHECK_FOR_APP_UPDATE':'false','GRYPE_DB_VALIDATE_AGE':'false'}
        q=subprocess.run([RT+'grype','sbom:'+str(sb),'-o','json','-q',*(['--vex',str(vex)] if vex else [])],capture_output=True,text=True,env=e,cwd=W)
        if q.returncode: return q.stderr[-300:]
        return sorted({m['vulnerability']['id'] for m in json.loads(q.stdout)['matches'] if m['artifact']['name']=='commons-text'})
    from collections import Counter
    rep=lambda f,v,n: dict(Counter('alert kept' if f(v) else 'alert gone' for _ in range(n)))
    print('  Trivy  no VEX',rep(trivy,None,1),'| CDX-VEX',rep(trivy,cv,8) if cv else 'no file','| OpenVEX',rep(trivy,ov,8))
    print('  Grype  no VEX',rep(grype,None,1),'| OpenVEX',rep(grype,ov,1))

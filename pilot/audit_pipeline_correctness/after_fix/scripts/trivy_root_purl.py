"""Emit bundles with the working clone, with and without a root purl, and repeat the scanners. One fixed and one vulnerable library in a named JAR."""
import sys,json,os,subprocess,collections,copy; sys.path.insert(0,'/tmp/sbom_fix')
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from sbom_recovery.emitter import emit_bundle; from sbom_recovery.method_evidence import VexEvidence; from sbom_recovery.outer_identity import OuterIdentity; from sbom_recovery.matcher import RecoveredComponent
W=Path('/tmp/sbom_fix_data/vexprobe/root'); W.mkdir(exist_ok=True); RT='/home/phucht/project/recovery_sbom2/.studio-data/runtime/'
def C(ga,v): g,a=ga.split(':'); return RecoveredComponent(group=g,artifact=a,ga=ga,candidate_versions=[v],matched_classes=1,reference_classes=1,containment=1.0,affinity=1.0,certain_in_db=True,sources=['t'],confidence_score=1.0)
T='org.apache.commons:commons-text'; I='commons-io:commons-io'
def ev(ga,v,cve,g,st): return VexEvidence(cve=cve,osv_id=g,ga=ga,state=st,detail='x',artifact='a.jar',component_versions=[v])
def outer(gav): g,a,v=gav.split(':'); return OuterIdentity(gav=gav,group=g,artifact=a,version=v,confidence='high',tier='intrinsic')
tv=('CVE-2022-42889','GHSA-599f-7c49-w659'); iv=('CVE-2024-47554','GHSA-78wr-2p64-hpwj')
cases={'app root':('org.example:app:1',),'root is a library too':('commons-io:commons-io:2.11.0',)}
def trivy(s,v):
    q=subprocess.run([RT+'trivy','sbom','--cache-dir','/tmp/sbom_audit/sc/trivy','--skip-db-update','--skip-java-db-update','--offline-scan','--format','json','--quiet',*(['--vex',v] if v else []),s],capture_output=True,text=True); assert not q.returncode,q.stderr[-300:]
    return tuple(sorted(x['VulnerabilityID'][-5:] for r in json.loads(q.stdout).get('Results') or [] for x in r.get('Vulnerabilities') or []))
def grype(s,v):
    e={**os.environ,'GRYPE_DB_CACHE_DIR':'/tmp/sbom_audit/sc/grype','GRYPE_DB_AUTO_UPDATE':'false','GRYPE_CHECK_FOR_APP_UPDATE':'false','GRYPE_DB_VALIDATE_AGE':'false'}
    q=subprocess.run([RT+'grype','sbom:'+s,'-o','json','-q',*(['--vex',v] if v else [])],capture_output=True,text=True,env=e); assert not q.returncode,q.stderr[-300:]
    return tuple(sorted({m['vulnerability']['id'][-4:] for m in json.loads(q.stdout)['matches']}))
jobs=[]
for name,(gav,) in cases.items():
    b=emit_bundle(artifact_name='app.jar',outer=outer(gav),components=[C(T,'1.9'),C(I,'2.11.0')],vex_items=[ev(T,'1.9',*tv,'resolved_with_pedigree'),ev(I,'2.11.0',*iv,'affected')])
    for rp in ('as emitted','no root purl'):
        s=copy.deepcopy(b['sbom'])
        if rp!='as emitted': s['metadata']['component'].pop('purl',None)
        p=W/f"{name}-{rp}".replace(' ','_'); json.dump(s,open(f'{p}.s.json','w')); json.dump(b['cyclonedx_vex'],open(f'{p}.c.json','w')); json.dump(b['openvex'],open(f'{p}.o.json','w'))
        for k in range(8): jobs+=[((name,rp,'trivy none'),trivy,f'{p}.s.json',None),((name,rp,'trivy cdx-vex'),trivy,f'{p}.s.json',f'{p}.c.json'),((name,rp,'trivy openvex'),trivy,f'{p}.s.json',f'{p}.o.json')]
        for k in range(2): jobs+=[((name,rp,'grype none'),grype,f'{p}.s.json',None),((name,rp,'grype openvex'),grype,f'{p}.s.json',f'{p}.o.json')]
t=collections.defaultdict(collections.Counter)
with ThreadPoolExecutor(4) as ex:
    for k,r in ex.map(lambda j:(j[0],j[1](*j[2:])),jobs): t[k][r]+=1
print('right answer: commons-text alert (42889 / w659) gone with VEX, commons-io alert (47554 / hpwj) kept')
for k,c in t.items(): print(*k,'|',dict(c))

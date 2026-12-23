"""Offline replay of dev + Red Hat decisions with the evidence trace; tests stricter versions of rule R2.
usage: d3_replay.py dev|redhat shard nshards"""
from common import *
import csv,json,collections,os
which,sh,n=sys.argv[1],int(sys.argv[2]),int(sys.argv[3])
R=Path('/home/phucht/project/recovery_sbom2'); L=set(json.load(open(R/'pilot/results/exploit_labels_lock.json'))['test_cves'])
from sbom_recovery.ondemand import OnDemandMethodVerifier
from sbom_recovery.bytecode import analyze_jar
OSV='/tmp/sbom_audit/osv/all.zip'
def cache(src,dst):
    if not Path(dst).exists():
        os.makedirs(dst); 
        for d in os.listdir(src):
            if d=='jars': subprocess.run(['cp','-al',f'{src}/jars',f'{dst}/jars'],check=True)
            else: subprocess.run(['cp','-r',f'{src}/{d}',f'{dst}/{d}'],check=True)
    return dst
out=[]
def rec(jar,ga,cve,ver,label,extra,V):
    if cve in L: return
    try:
        o=analyze_jar(jar,inspect_nested=True,collect_calls=False,keep_classes=False).obfuscated if which=='dev' else None
        kw=dict(allow_class_absence_clear=True,jar_obfuscated=o) if which=='dev' else {}
        ev,res=V.verify_finding(jar,ga,cve,installed_version=ver,declared_affected=True,**kw)
    except Exception as e:
        out.append(dict(ga=ga,cve=cve,ver=ver,label=label,state='error',err=repr(e)[:200],**extra)); return
    m=[t for t in ev.method_trace if t['kind']=='method']; miss=0
    if res.form:
        keys=set(res.form.norm_forms)|set(res.form.forms)
        for c in {(t['copy'],t['origin']) for t in ev.method_trace if t['kind']=='copy'}:
            sn=c[0].rsplit('/',1)[-1]; have={t['signature_key'] for t in m if (t['copy'],t['origin'])==c}
            miss+=sum(1 for k in keys if k.split('#')[0]==sn and k not in have and ((res.form.norm_forms.get(k) or res.form.forms.get(k))['fixed']))
    c=collections.Counter(t['result'] for t in m); hk=sum(t.get('result')=='missing_serializable_hook' for t in ev.method_trace)
    refs=set(res.vuln_versions)|set(res.fixed_versions)
    out.append(dict(ga=ga,cve=cve,ver=ver,label=label,state=ev.state,rule=ev.rule,conf=ev.confidence,status=res.status if not res.form else 'resolved',fixed=c['fixed'],vuln=c['vulnerable'],nomatch=len(m)-c['fixed']-c['vulnerable'],hooks=hk,missing=miss,ncopies=sum(t['kind']=='copy' for t in ev.method_trace),rel='reference' if ver in refs else 'independent',detail=ev.detail[:160],**extra))
if which=='dev':
    cs=[r for r in csv.DictReader(open(R/'pilot/results/exploit_test_cases.csv')) if r['split']=='dev']
    gas=sorted({r['group']+':'+r['artifact'] for r in cs})
    V=OnDemandMethodVerifier(cache_dir=Path(cache(str(R/'pilot/work/exploit_eval/cache'),f'/tmp/sbom_audit/w/dev{sh}')),osv_zip=Path(OSV),seed_forms_path=None,online=False)
    for r in cs:
        ga=r['group']+':'+r['artifact']
        if gas.index(ga)%n==sh: rec(R/f"pilot/work/exploit_eval/jars/{r['jar_sha1']}.jar",ga,r['cve'],r['version'],r['label'],dict(role=r['role'],grp=''),V)
else:
    rows=[(r['group'],r) for r in csv.DictReader(open(R/'pilot/results/redhat_backport_scored.csv'))]+[('random',r) for r in csv.DictReader(open(R/'pilot/results/redhat_random_scored.csv')) if r['verdict'] in('patched','unpatched')]
    gas=sorted({r['ga'] for _,r in rows})
    V=OnDemandMethodVerifier(Path(cache(str(R/f'pilot/work/redhat_tool_trial/after_d9/{sh}'),f'/tmp/sbom_audit/w/rh{sh}')),osv_zip=Path('/tmp/sbom_audit/osv_rh/all.zip'),online=False)
    for g,r in rows:
        if gas.index(r['ga'])%4!=sh: continue
        a=r['ga'].replace(':','__'); j=R/f"pilot/work/redhat/jars/{a}__{r['redhat_version']}.jar"
        if j.is_file(): rec(j,r['ga'],r['cve'],r['redhat_version'],r['verdict'],dict(role='',grp=g),V)
json.dump(out,open(f'/tmp/sbom_audit/d3_{which}_{sh}.json','w'))
print(which,sh,len(out),collections.Counter(o['state'] for o in out))

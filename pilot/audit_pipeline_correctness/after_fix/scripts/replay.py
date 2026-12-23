"""Offline replay of the labelled cases. usage: replay.py ENGINE_DIR dev|redhat SHARD N OUT"""
import sys,csv,json,collections
from pathlib import Path
eng,which,sh,n,outp=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),sys.argv[5]
sys.path.insert(0,eng); import sbom_recovery; assert sbom_recovery.__file__.startswith(eng)
from sbom_recovery.ondemand import OnDemandMethodVerifier
from sbom_recovery.bytecode import analyze_jar
R=Path('/home/phucht/project/recovery_sbom2'); D=Path('/tmp/sbom_fix_data')
L=set(json.load(open(R/'pilot/results/exploit_labels_lock.json'))['test_cves']); out=[]
def rec(jar,ga,cve,ver,label,extra,V):
    assert cve not in L
    kw={}
    if which=='dev': kw=dict(allow_class_absence_clear=True,jar_obfuscated=analyze_jar(jar,inspect_nested=True,collect_calls=False,keep_classes=False).obfuscated)
    try: ev,res=V.verify_finding(jar,ga,cve,installed_version=ver,declared_affected=True,**kw)
    except Exception as e: out.append(dict(ga=ga,cve=cve,ver=ver,label=label,state='error',err=repr(e)[:300],**extra)); return
    refs=set(res.vuln_versions)|set(res.fixed_versions); f=res.form; miss=[]; mcls=[]
    if f:
        keys={k:(f.norm_forms.get(k) or f.forms.get(k)) for k in set(f.norm_forms)|set(f.forms)}
        cps={(t['copy'],t['origin']) for t in ev.method_trace if t['kind']=='copy'}
        for c in cps:
            sn=c[0].rsplit('/',1)[-1]; have={t['signature_key'] for t in ev.method_trace if t['kind']=='method' and (t['copy'],t['origin'])==c}
            miss+=[(k,bool(v['vuln']),bool(v['fixed'])) for k,v in keys.items() if k.split('#')[0]==sn and k not in have]
        mcls=sorted({k.split('#')[0] for k in keys}-{c[0].rsplit('/',1)[-1] for c in cps})
    out.append(dict(ga=ga,cve=cve,ver=ver,label=label,state=ev.state,rule=ev.rule,conf=ev.confidence,detail=ev.detail,status=res.status,rel='' if not f else 'reference' if ver in refs else 'independent',
        meth=[(t['copy'],t['signature_key'],t['level'],t['result']) for t in ev.method_trace if t['kind']=='method'],hooks=sum(t.get('result')=='missing_serializable_hook' for t in ev.method_trace),miss=miss,mcls=mcls,jar=str(jar),**extra))
if which=='dev':
    cs=[r for r in csv.DictReader(open(R/'pilot/results/exploit_test_cases.csv')) if r['split']=='dev']; gas=sorted({r['group']+':'+r['artifact'] for r in cs})
    V=OnDemandMethodVerifier(cache_dir=D/'dev',osv_zip=Path('/tmp/sbom_audit/osv/all.zip'),seed_forms_path=None,online=False)
    for r in cs:
        ga=r['group']+':'+r['artifact']
        if gas.index(ga)%n==sh: rec(R/f"pilot/work/exploit_eval/jars/{r['jar_sha1']}.jar",ga,r['cve'],r['version'],r['label'],dict(role=r['role'],grp=''),V)
else:
    rows=[(r['group'],r) for r in csv.DictReader(open(R/'pilot/results/redhat_backport_scored.csv'))]+[('random',r) for r in csv.DictReader(open(R/'pilot/results/redhat_random_scored.csv')) if r['verdict'] in('patched','unpatched')]
    gas=sorted({r['ga'] for _,r in rows}); V=OnDemandMethodVerifier(D/f'rh/{sh}',osv_zip=Path('/tmp/sbom_audit/osv_rh/all.zip'),online=False)
    for g,r in rows:
        if gas.index(r['ga'])%4!=sh or r['cve'] in L: continue
        j=R/f"pilot/work/redhat/jars/{r['ga'].replace(':','__')}__{r['redhat_version']}.jar"
        if j.is_file(): rec(j,r['ga'],r['cve'],r['redhat_version'],r['verdict'],dict(role='',grp=g),V)
json.dump(out,open(outp,'w')); print(which,sh,len(out),dict(collections.Counter(o['state'] for o in out)))

"""Known CVE, version true / unknown / wrong: does the verdict change? dev split only. usage: shard"""
from common import *
import csv,json,collections
sh=int(sys.argv[1]); R=Path('/home/phucht/project/recovery_sbom2')
from sbom_recovery.ondemand import OnDemandMethodVerifier
from sbom_recovery.bytecode import analyze_jar
cs=[r for r in csv.DictReader(open(R/'pilot/results/exploit_test_cases.csv')) if r['split']=='dev' and r['role']!='disputed']
L=set(json.load(open(R/'pilot/results/exploit_labels_lock.json'))['test_cves']); assert not L&{r['cve'] for r in cs}
rec={(r['cve'],r['artifact'],r['version']):r for r in csv.DictReader(open(R/'pilot/results/exploit_eval_dev.csv'))}
gas=sorted({r['group']+':'+r['artifact'] for r in cs}); V=OnDemandMethodVerifier(cache_dir=Path(f'/tmp/sbom_audit/w/dev{sh}'),osv_zip=Path('/tmp/sbom_audit/osv/all.zip'),seed_forms_path=None,online=False)
out=[]
for r in cs:
    ga=r['group']+':'+r['artifact']; q=rec[(r['cve'],r['artifact'],r['version'])]
    if gas.index(ga)%3!=sh or q['status']!='resolved': continue
    j=R/f"pilot/work/exploit_eval/jars/{r['jar_sha1']}.jar"; o=analyze_jar(j,inspect_nested=True).obfuscated
    row=dict(cve=r['cve'],ga=ga,ver=r['version'],label=r['label'],rel=q['relation'],recorded=q['state'])
    vs=[x['version'] for x in cs if x['group']+':'+x['artifact']==ga and x['cve']==r['cve']]
    other=q['fixed_refs'].split()[-1:] if r['label']=='vulnerable' else q['vuln_refs'].split()[:1]
    for k,v in (('true',r['version']),('unknown',''),('wrong',other[0] if other else '')):
        ev,_=V.verify_finding(j,ga,r['cve'],installed_version=v,declared_affected=True,allow_class_absence_clear=True,jar_obfuscated=o); row[k]=ev.state; row[k+'_rule']=ev.rule
    out.append(row)
json.dump(out,open(f'/tmp/sbom_audit/d7_{sh}.json','w')); print('d7',sh,len(out))

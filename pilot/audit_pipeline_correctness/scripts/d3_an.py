import json,glob,collections,csv
R='/home/phucht/project/recovery_sbom2/'
D={w:[r for f in sorted(glob.glob(f'/tmp/sbom_audit/d3_{w}_*.json')) for r in json.load(open(f))] for w in('dev','redhat')}
old={(r['cve'],r['group']+':'+r['artifact'],r['version']):r['state'] for r in csv.DictReader(open(R+'pilot/results/exploit_eval_dev.csv'))}
d=D['dev']; print('dev replay == recorded:',sum(old.get((r['cve'],r['ga'],r['ver']))==r['state'] for r in d),'/',len(d))
o2={(r['cve'],r['ga'],r['redhat_version']):r['tool_state'] for r in csv.DictReader(open(R+'pilot/results/redhat_tool_trial_after_d9.csv'))}
x=[r for r in D['redhat']]; print('redhat replay == recorded:',sum(o2.get((r['cve'],r['ga'],r['ver']))==r['state'] for r in x),'/',len(x),'recorded rows',len(o2))
SAFE={'not_affected','resolved_with_pedigree'}
for w,bad in(('dev','vulnerable'),('redhat','unpatched')):
    for rel in('independent','reference'):
        rs=[r for r in D[w] if r.get('rel')==rel and r['state'] in SAFE and r['rule'].startswith('R2') and (w!='dev' or r['role']!='disputed')]
        def cnt(f): 
            a=[r for r in rs if f(r)]; return f"{len(a)} ({sum(r['label']==bad for r in a)} wrong)"
        print(w,rel,'R2 clears',cnt(lambda r:1),'| contradiction inside (vuln triplet/hook)',cnt(lambda r:r['vuln']+r['hooks']>0),'| unmatched present method',cnt(lambda r:r['vuln']+r['hooks']==0 and r['nomatch']>0),'| signature method missing only',cnt(lambda r:r['vuln']+r['hooks']+r['nomatch']==0 and r['missing']>0),'| all methods proven fixed',cnt(lambda r:r['vuln']+r['hooks']+r['nomatch']+r['missing']==0))
        for r in rs:
            if r['label']==bad or r['vuln']+r['hooks']>0: print('    ',r['cve'],r['ga'],r['ver'],r['label'],{k:r[k] for k in('fixed','vuln','nomatch','hooks','missing','ncopies','rule')})
print(collections.Counter((r['label'],r['state'],r['rule']) for r in D['redhat']).most_common(40))

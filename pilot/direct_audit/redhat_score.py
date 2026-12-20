"""Join bytecode verdicts with standalone scanner alerts for each (Red Hat build, CVE)."""
import csv,collections,json,sys
from pathlib import Path
R=Path('pilot/results')
ver=list(csv.DictReader(open(R/'redhat_backport_verify.csv')))
scan={(r['ga'],r['redhat_version']):r for r in csv.DictReader(open(R/'redhat_scan_verify.csv'))}
out=[]
for v in ver:
 s=scan.get((v['ga'],v['redhat_version']))
 r={k:v.get(k,'') for k in ['group','ga','redhat_version','upstream_version','cve','advisories','upstream_fixed','verdict','fix_classes_differ','fix_classes_in_both','control_differ','control_classes','fix_refs']}
 ids={v['cve'],*v['advisories'].split('|')}
 for t in ['trivy','grype','osv']:
  if not s:r[t]='no_jar';continue
  got=set(s[t+'_ids'].split('|'))
  r[t]=('alert' if ids&got else 'no_alert') if s[t+'_status']=='ok' else s[t+'_status']
  r[t+'_identified']='|'.join(x for x in s[t+'_packages'].split('|') if x.split('@')[-1]==v['redhat_version'])[:120]
 out.append(r)
with open(R/'redhat_backport_scored.csv','w') as fh:
 w=csv.DictWriter(fh,fieldnames=list(dict.fromkeys(k for r in out for k in r)));w.writeheader();w.writerows(out)
T=['trivy','grype','osv']
for g in ['A_fixed','B_affected']:
 for verdict in ['patched','unpatched','noisy_rebuild','no_fix_patch','fix_classes_absent','no_upstream_jar','no_redhat_jar']:
  rs=[r for r in out if r['group']==g and r['verdict']==verdict]
  if rs:print(f"{g:10} {verdict:18} n={len(rs):3} "+'  '.join(f"{t}={sum(r[t]=='alert' for r in rs)}" for t in T)+f"  any={sum(any(r[t]=='alert' for t in T) for r in rs)} all3={sum(all(r[t]=='alert' for t in T) for r in rs)}")
p=[r for r in out if r['group']=='A_fixed' and r['verdict']=='patched']
print('patched & missed by a tool:',[(r['ga'],r['redhat_version'],r['cve'],[t for t in T if r[t]!='alert']) for r in p if not all(r[t]=='alert' for t in T)])
print('identified version examples:',[(r['ga'],r['trivy_identified'][:60]) for r in p[:3]])

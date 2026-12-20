"""Score target-CVE alerts on owned rootfs (dpkg .list present) for Trivy and Grype."""
import csv,gzip,json,collections
from pathlib import Path
O=Path('pilot/work/direct_audit/owned/raw');res=Path('pilot/results')
bp=list(csv.DictReader(open(res/'direct_audit_backports.csv')))
def trivy(tag,cve):
 d=json.load(gzip.open(O/f'{tag}.trivy.json.gz'));rs=d.get('Results',[])
 hits=sorted({f"{r['Class']}:{v['PkgName']}" for r in rs for v in r.get('Vulnerabilities',[]) or [] if v['VulnerabilityID']==cve})
 lang=sum(len(r.get('Packages') or []) for r in rs if r['Class']=='lang-pkgs')
 return ('alert' if hits else 'no_alert'),'|'.join(hits),lang
def grype(tag,cve):
 d=json.load(gzip.open(O/f'{tag}.grype.json.gz'))
 hits=sorted({f"{m['artifact']['type']}:{m['artifact']['name']}" for m in d['matches'] if cve in [m['vulnerability']['id'],*[v['id'] for v in m.get('relatedVulnerabilities',[])]]})
 return ('alert' if hits else 'no_alert'),'|'.join(hits),(d.get('distro') or {}).get('name','')
def syft(tag):
 d=json.load(gzip.open(O/f'{tag}.syft.json.gz'))
 jars={a['id'] for a in d['artifacts'] if a['type']=='java-archive'}
 owned={r['child'] for r in d['artifactRelationships'] if r['type']=='ownership-by-file-overlap'}
 return len(jars),len(jars&owned)
rows=[]
for x in bp:
 r=dict(case=x['case'],cve=x['cve'],ga=x['ga'],src=x['src'],release=x['release'])
 for side in ['pre','post']:
  tag=(x['case']+side) if x['case'][0]=='d' else (x['case']+'-'+side if x['case']=='u-tomcat' else 'u-logback-'+side)
  if not (O/f'{tag}.trivy.status').exists():
   for k in ['trivy','trivy_match','trivy_lang_pkgs','grype','grype_match','grype_distro','syft_jars','syft_jars_owned']:r[f'owned_{k}_{side}']='unavailable'
   continue
  a,b,c=trivy(tag,x['cve']);r.update({f'owned_trivy_{side}':a,f'owned_trivy_match_{side}':b,f'owned_trivy_lang_pkgs_{side}':c})
  a,b,c=grype(tag,x['cve']);r.update({f'owned_grype_{side}':a,f'owned_grype_match_{side}':b,f'owned_grype_distro_{side}':c})
  a,b=syft(tag);r.update({f'owned_syft_jars_{side}':a,f'owned_syft_jars_owned_{side}':b})
 rows.append(r)
with open(res/'direct_audit_owned_rootfs.csv','w') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
d=rows[:34]
for t in ['trivy','grype']:
 print(t,collections.Counter((x[f'owned_{t}_pre'],x[f'owned_{t}_post']) for x in d))
print('trivy lang pkgs post (sum)',sum(int(x['owned_trivy_lang_pkgs_post']) for x in d))
print('syft jars/owned post',sum(int(x['owned_syft_jars_post']) for x in d),sum(int(x['owned_syft_jars_owned_post']) for x in d))
print('grype post alerts',[(x['case'],x['owned_grype_match_post']) for x in d if x['owned_grype_post']=='alert'])
print('grype pre no-alert',[(x['case'],x['cve']) for x in d if x['owned_grype_pre']!='alert'])
print('trivy pre no-alert',[(x['case'],x['cve']) for x in d if x['owned_trivy_pre']!='alert'])
for x in rows[34:]:print({k:v for k,v in x.items() if k.startswith(('case','owned_trivy_p','owned_grype_p','owned_trivy_match','owned_grype_match'))})

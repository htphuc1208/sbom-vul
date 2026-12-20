"""Sanity check: install pre/post .deb into a real distro image with dpkg, then scan the image
with Trivy (image mode, docker source) and Grype (docker:). Compares with owned-rootfs emulation."""
import csv,json,gzip,os,subprocess,shutil,time
from pathlib import Path
root=Path.cwd();W=root/'pilot/work/direct_audit';L=W/'latest';D=W/'docker';(D/'raw').mkdir(parents=True,exist_ok=True)
rows=list(csv.DictReader(open('pilot/results/census_s2_debian_auto.csv')))
cases=[]
for i in [0,6,19]:
 r=rows[i]
 for side in ['pre','post']:
  v=r[side+'_deb_ver'].split(':')[-1];p=list((root/'pilot/work/census_s2/debs').glob(f"{r['binary_pkg']}_{v}_*.deb"));assert len(p)==1
  cases.append((f'd{i:02}{side}',p[0],'debian:'+r['release']+'-slim',r['cve']))
for side,v in [('pre','9.0.58-1'),('post','9.0.58-1ubuntu0.2')]:cases.append(('u-tomcat-'+side,W/'ubuntu'/f'libtomcat9-java_{v}_all.deb','ubuntu:jammy','CVE-2023-44487'))
env=dict(os.environ,GRYPE_DB_CACHE_DIR=str(L/'grype-cache'),GRYPE_DB_AUTO_UPDATE='false',GRYPE_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_VALIDATE_AGE='false',GRYPE_DB_VALIDATE_BY_HASH_ON_START='false',SYFT_CHECK_FOR_APP_UPDATE='false')
out=[]
for tag,deb,base,cve in cases:
 ctx=D/'ctx'/tag;ctx.mkdir(parents=True,exist_ok=True);shutil.copy(deb,ctx/'pkg.deb')
 (ctx/'Dockerfile').write_text(f"FROM {base}\nCOPY pkg.deb /tmp/pkg.deb\nRUN dpkg -i --force-depends /tmp/pkg.deb && rm /tmp/pkg.deb\n")
 img='sbomaudit/'+tag.replace('.','-')+':latest'
 subprocess.run(['docker','build','-q','-t',img,str(ctx)],check=True,capture_output=True)
 res=dict(case=tag,image=img,base=base,deb=deb.name,cve=cve)
 for tool,args in [('trivy',[L/'trivy','image','--image-src','docker','--skip-version-check','--cache-dir',L/'trivy-cache','--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln','--list-all-pkgs','--format','json',img]),('grype',[L/'grype','docker:'+img,'-o','json','-q'])]:
  r=subprocess.run(list(map(str,args)),capture_output=True,env=env,timeout=600)
  gzip.open(D/'raw'/f'{tag}.{tool}.json.gz','wb').write(r.stdout);(D/'raw'/f'{tag}.{tool}.log').write_bytes(r.stderr)
  d=json.loads(r.stdout or b'{}')
  if tool=='trivy':
   hits=sorted({f"{x['Class']}:{v['PkgName']}" for x in d.get('Results',[]) for v in x.get('Vulnerabilities') or [] if v['VulnerabilityID']==cve})
   res['trivy_lang_jars']=sum(len(x.get('Packages') or []) for x in d.get('Results',[]) if x['Class']=='lang-pkgs')
  else:
   hits=sorted({f"{m['artifact']['type']}:{m['artifact']['name']}" for m in d.get('matches',[]) if cve in [m['vulnerability']['id'],*[v['id'] for v in m.get('relatedVulnerabilities',[])]]})
  res[tool+'_rc']=r.returncode;res[tool]='alert' if hits else 'no_alert';res[tool+'_match']='|'.join(hits)
 print(res,flush=True);out.append(res)
with open('pilot/results/direct_audit_docker_check.csv','w') as f:
 w=csv.DictWriter(f,fieldnames=list(out[0]));w.writeheader();w.writerows(out)

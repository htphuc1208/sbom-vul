"""Rebuild per-package rootfs with dpkg ownership data (info/<pkg>.list, .md5sums),
as dpkg writes on a real install, then rescan with Trivy (OS+lang) and Grype/Syft.
Usage: python3 owned_roots.py build|scan [tag-prefix ...]"""
import csv,gzip,json,os,subprocess,sys,tarfile,io,time,shutil
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
root=Path.cwd();W=root/'pilot/work/direct_audit';L=W/'latest';O=W/'owned';(O/'raw').mkdir(parents=True,exist_ok=True);(O/'roots').mkdir(exist_ok=True)
rows=list(csv.DictReader(open('pilot/results/census_s2_debian_auto.csv')))
jobs=[]
for i,r in enumerate(rows):
 for side in ['pre','post']:
  v=r[side+'_deb_ver'].split(':')[-1];p=list((root/'pilot/work/census_s2/debs').glob(f"{r['binary_pkg']}_{v}_*.deb"));assert len(p)==1
  jobs.append((f'd{i:02}{side}',p[0]))
for side,v in [('pre','9.0.58-1'),('post','9.0.58-1ubuntu0.2')]:jobs.append(('u-tomcat-'+side,W/'ubuntu'/f'libtomcat9-java_{v}_all.deb'))
jobs.append(('u-logback-post',W/'ubuntu/liblogback-java_1.2.11-5_all.deb'))
pref=sys.argv[2:]
jobs=[j for j in jobs if not pref or j[0].startswith(tuple(pref))]
def build(j):
 tag,deb=j;src=W/'roots'/tag;d=O/'roots'/tag
 if d.exists():return
 subprocess.run(['cp','-al',src,d],check=True)
 pkg=subprocess.check_output(['dpkg-deb','-f',deb,'Package']).decode().strip()
 info=d/'var/lib/dpkg/info';info.mkdir(parents=True,exist_ok=True)
 names=subprocess.check_output(f"dpkg-deb --fsys-tarfile '{deb}' | tar -t",shell=True).decode().splitlines()
 lines=['/.' if n in ('./','.') else '/'+n.removeprefix('./').rstrip('/') for n in names]
 (info/f'{pkg}.list').write_text('\n'.join(lines)+'\n')
 ctl=subprocess.check_output(['dpkg-deb','--ctrl-tarfile',deb])
 with tarfile.open(fileobj=io.BytesIO(ctl)) as t:
  for m in t:
   if m.isfile() and m.name.lstrip('./')=='md5sums':(info/f'{pkg}.md5sums').write_bytes(t.extractfile(m).read())
env=dict(os.environ,GOMAXPROCS='2',SYFT_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_CACHE_DIR=str(L/'grype-cache'),GRYPE_DB_AUTO_UPDATE='false',GRYPE_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_VALIDATE_AGE='false',GRYPE_DB_VALIDATE_BY_HASH_ON_START='false')
def scan(task):
 tag,tool=task;d=O/'roots'/tag;o=O/'raw'/f'{tag}.{tool}';st=Path(str(o)+'.status')
 if st.exists():return
 args={'trivy':[L/'trivy','rootfs','--skip-version-check','--cache-dir',L/'trivy-cache','--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln','--list-all-pkgs','--format','json',d],
       'grype':[L/'grype','dir:'+str(d),'-o','json','-q'],
       'syft':[L/'syft','scan','dir:'+str(d),'-o','syft-json','-q']}[tool]
 t0=time.time();r=subprocess.run(args,capture_output=True,env=env,timeout=300)
 with gzip.open(str(o)+'.json.gz','wb') as f:f.write(r.stdout)
 Path(str(o)+'.log').write_bytes(r.stderr);st.write_text(json.dumps(dict(rc=r.returncode,seconds=round(time.time()-t0,2),args=list(map(str,args)))))
if sys.argv[1]=='build':
 with ThreadPoolExecutor(4) as ex:list(ex.map(build,jobs))
else:
 with ThreadPoolExecutor(3) as ex:list(ex.map(scan,[(t,tool) for t,_ in jobs for tool in ['trivy','grype','syft']]))

import csv,gzip,hashlib,json,os,subprocess,sys,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
root=Path.cwd(); W=root/'pilot/work/direct_audit'; R=root/'.studio-data/runtime'
syft=Path.home()/'project/proj3_hust/.tools/bin/syft'
env=dict(os.environ,GOMAXPROCS='2',SYFT_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_CACHE_DIR=str(R/'grype-cache'),GRYPE_DB_AUTO_UPDATE='false',GRYPE_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_VALIDATE_AGE='false',GRYPE_DB_VALIDATE_BY_HASH_ON_START='false',OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(R/'osv'))
entries=[]
def add(batch,tag,p,name):
 d=W/'inputs'/batch/tag;d.mkdir(exist_ok=True,parents=True);f=d/name
 if not f.exists():os.link(p,f)
 entries.append(dict(batch=batch,tag=tag,name=name,source=str(p.relative_to(root)),sha256=hashlib.sha256(f.read_bytes()).hexdigest()))
import shutil
rows=list(csv.DictReader(open('pilot/results/direct_audit_components.csv')))
manifest=json.loads((W/'inputs.json').read_text())
positive={r['tag'] for r in rows if r['tag'].startswith(('j','c'))}
for e in manifest:
 if e['tag'] in positive:
  add('single-'+e['tag'],e['tag'],root/e['source'],e['name'])
def run(task):
 b,t=task;d=W/'inputs'/b;o=W/'raw'/f'{b}.{t}'; status=Path(str(o)+'.status')
 if status.exists():return
 args={'syft':[syft,'scan','dir:'+str(d),'-o','syft-json','-q'],'trivy':[R/'trivy','rootfs','--skip-version-check','--cache-dir',W/'trivy-cache','--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln','--list-all-pkgs','--format','json',d],'grype':[R/'grype','dir:'+str(d),'-o','json','-q'],'osv':[R/'osv-scanner','scan','source','--offline','--no-ignore','--all-packages','--x-plugins=java/archive','-r','-f','json',d]}[t]
 start=time.time()
 try:
  r=subprocess.run(args,capture_output=True,env=env,timeout=240);rc=r.returncode;data=r.stdout;err=r.stderr
 except subprocess.TimeoutExpired as e:rc=124;data=e.stdout or b'';err=e.stderr or b''
 with gzip.open(str(o)+'.json.gz','wb') as f:f.write(data)
 Path(str(o)+'.log').write_bytes(err);status.write_text(json.dumps(dict(rc=rc,seconds=round(time.time()-start,2),args=list(map(str,args)))))
tasks=[(e['batch'],t) for e in entries for t in ['trivy','osv','syft']]
with ThreadPoolExecutor(3) as pool:list(pool.map(run,tasks))

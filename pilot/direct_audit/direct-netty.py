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
controls=sorted((W/'controls').glob('*.jar'))
for i,p in enumerate(controls):add('check','c'+str(i),p,p.name)
m=sorted((root/'pilot/work/census_s3/uber_jars').glob('*.jar'))
warm=[p for p in m if '__flink-shaded-' in p.name]+m[:4]
for i,p in enumerate(warm+[p for p in m if p not in warm]):
 g,a,v=p.stem.split('__');add('check' if i<len(warm) else f'm{(i-len(warm))//16:02}','j'+str(i),p,f'{a}-{v}.jar')
rows=list(csv.DictReader(open('pilot/results/census_s2_debian_auto.csv')))
for i,r in enumerate(rows):
 for side in ['pre','post']:
  tag=f'd{i:02}{side}';p=Path(r[side+'_jar']);assert hashlib.sha256(p.read_bytes()).hexdigest()==r[side+'_sha256']
  add(tag,tag,p,r['ga'].split(':')[1]+'-'+r['upstream_version']+'.jar')
for a in ['core','classic']:
 for side in ['pre','post']:
  name=f'logback-{a}-1.2.11.jar';p=W/'ubuntu'/('upstream-logback-'+a+'.jar' if side=='pre' else 'noble/usr/share/java/'+name);t=f'u-{a}-{side}';add(t,t,p,name)
for side,v in [('pre','9.0.58-1'),('post','9.0.58-1ubuntu0.2')]:
 name='tomcat9-coyote-9.0.58.jar';tag='u-tomcat-'+side;add(tag,tag,W/'ubuntu'/v/'usr/share/java'/name,name)
p=W/'netty-codec-http2-4.1.100.Final.jar'
add('netty-upstream','netty-upstream',p,p.name)
for p in sorted((root/'pilot/work/real_corpus/jars').glob('*__flink-shaded-netty__4.1.100*')):
 v=p.stem.split('__')[-1];t='flink-'+v.split('-')[-1];add(t,t,p,'flink-shaded-netty-'+v+'.jar')
(W/'inputs.json').write_text(json.dumps(entries,indent=1))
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
tasks=[(b,t) for b in dict.fromkeys(e['batch'] for e in entries) for t in ['trivy','osv','syft','grype'] if (sys.argv[1]=='check')==(b=='check')]
tasks=[x for x in tasks if x[0].startswith(('netty-','flink-'))]
with ThreadPoolExecutor(3) as pool:list(pool.map(run,tasks))

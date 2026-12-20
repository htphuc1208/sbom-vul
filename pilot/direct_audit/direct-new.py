from pathlib import Path
import os,json,csv,sys,subprocess,gzip,time,hashlib
from concurrent.futures import ThreadPoolExecutor
root=Path.cwd();base=root/'pilot/work/direct_audit';W=base/'latest';R=W;syft=R/'syft';t=sys.argv[1]
entries=json.loads((base/'inputs.json').read_text())
positive={row['tag'] for row in csv.DictReader(open('pilot/results/direct_audit_components.csv'))}
for e in entries:
 tag=e['tag']
 if tag.startswith('j') and tag not in positive:e['batch']='bulk'+str(int(tag[1:])//64)
 else:e['batch']=tag
 if tag.startswith('d'):
  paths=[p for p in (base/'roots'/tag).rglob('*.jar') if not p.is_symlink() and p.stat().st_size==(root/e['source']).stat().st_size and hashlib.sha256(p.read_bytes()).hexdigest()==e['sha256']]
  assert len(paths)==1,(tag,paths)
  e['name']=paths[0].name;e['batch']='ship-'+tag
 d=W/'inputs'/e['batch']/tag;d.mkdir(exist_ok=True,parents=True);p=d/e['name']
 if not p.exists():os.link(root/e['source'],p)
(W/'inputs.json').write_text(json.dumps(entries));(W/'raw').mkdir(exist_ok=True)
env=dict(os.environ,GOMAXPROCS='2',SYFT_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_CACHE_DIR=str(R/'grype-cache'),GRYPE_DB_AUTO_UPDATE='false',GRYPE_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_VALIDATE_AGE='false',GRYPE_DB_VALIDATE_BY_HASH_ON_START='false',OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(R/'osv'))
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

tasks=[(b,t) for b in dict.fromkeys(e['batch'] for e in entries)]
if t=='grype':
 # Preserve standalone attribution for case/control pairs. Catalog the large Maven panel in its original batches.
 groups={e['batch']:e['batch'] for e in entries}
 for old in json.loads((base/'inputs.json').read_text()):
  if old['tag'].startswith(('c','j')):groups[old['tag']]=old['batch']
 used={}
 for e in entries:
  if e['tag'].startswith('d'):
   side='post' if 'post' in e['tag'] else 'pre' if 'pre' in e['tag'] else 'extra'
   idx=0
   while e['name'] in used.get((side,idx),set()):idx+=1
   used.setdefault((side,idx),set()).add(e['name'])
   e['batch']=f'cases-{side}-{idx}'
   d=W/'inputs'/e['batch']/e['tag'];d.mkdir(exist_ok=True,parents=True)
   if not (d/e['name']).exists():os.link(root/e['source'],d/e['name'])
  if e['tag'].startswith(('j','c')):
   e['batch']='gr-bulk'+str(int(e['tag'][1:])//64) if e['tag'][0]=='j' else 'gr-controls'
   d=W/'inputs'/e['batch']/e['tag'];d.mkdir(exist_ok=True,parents=True)
   if not (d/e['name']).exists():os.link(root/e['source'],d/e['name'])
 (W/'grype-inputs.json').write_text(json.dumps(entries))
 tasks=[(b,t) for b in dict.fromkeys(e['batch'] for e in entries)]
with ThreadPoolExecutor(2 if t=='grype' else 3) as ex:list(ex.map(run,tasks))

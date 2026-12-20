"""Scan Red Hat Maven jars standalone (JAR-only workflow) with Trivy, Grype, OSV-Scanner using the
2026-12-20 offline snapshots, one sub-directory per jar so findings are attributed per file.
Usage: redhat_scan.py <csv with ga,redhat_version columns> <run-name>"""
import sys,csv,json,gzip,os,subprocess,time,collections,hashlib
from pathlib import Path
from urllib.parse import unquote
from concurrent.futures import ThreadPoolExecutor
root=Path.cwd();L=root/'pilot/work/direct_audit/latest';W=root/'pilot/work/redhat';S=W/'scan'/sys.argv[2];J=W/'jars'
(S/'raw').mkdir(parents=True,exist_ok=True)
builds=sorted({(r['ga'],r['redhat_version']) for r in csv.DictReader(open(sys.argv[1]))})
man=[]
for i,(ga,v) in enumerate(builds):
 g,a=ga.split(':');src=J/f'{g}__{a}__{v}.jar'
 if not src.exists() or src.stat().st_size==0:continue
 tag=f'r{i:04d}';batch=f'b{len(man)//32:03d}';d=S/'inputs'/batch/tag;d.mkdir(parents=True,exist_ok=True)
 if not (d/f'{a}-{v}.jar').exists():os.link(src,d/f'{a}-{v}.jar')
 man.append(dict(tag=tag,batch=batch,ga=ga,redhat_version=v,sha256=hashlib.sha256(src.read_bytes()).hexdigest()))
(S/'inputs.json').write_text(json.dumps(man,indent=1))
env=dict(os.environ,GOMAXPROCS='2',GRYPE_DB_CACHE_DIR=str(L/'grype-cache'),GRYPE_DB_AUTO_UPDATE='false',GRYPE_CHECK_FOR_APP_UPDATE='false',GRYPE_DB_VALIDATE_AGE='false',GRYPE_DB_VALIDATE_BY_HASH_ON_START='false',OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(L/'osv'))
def run(task):
 b,t=task;d=S/'inputs'/b;o=S/'raw'/f'{b}.{t}';st=Path(str(o)+'.status')
 if st.exists():return
 args={'trivy':[L/'trivy','rootfs','--skip-version-check','--cache-dir',L/'trivy-cache','--skip-db-update','--skip-java-db-update','--offline-scan','--scanners','vuln','--list-all-pkgs','--format','json',d],
       'grype':[L/'grype','dir:'+str(d),'-o','json','-q'],
       'osv':[L/'osv-scanner','scan','source','--offline','--no-ignore','--all-packages','--x-plugins=java/archive','-r','-f','json',d]}[t]
 t0=time.time();r=subprocess.run(list(map(str,args)),capture_output=True,env=env,timeout=900)
 with gzip.open(str(o)+'.json.gz','wb') as f:f.write(r.stdout)
 Path(str(o)+'.log').write_bytes(r.stderr);st.write_text(json.dumps(dict(rc=r.returncode,seconds=round(time.time()-t0,2),args=list(map(str,args)))))
batches=sorted({m['batch'] for m in man})
with ThreadPoolExecutor(3) as ex:list(ex.map(run,[(b,t) for b in batches for t in ['trivy','grype','osv']]))
# parse: per tag, per tool -> set of vuln ids (incl. aliases) and identified package@version
tags={m['tag'] for m in man};alerts=collections.defaultdict(set);pk=collections.defaultdict(set);state={}
def tag_of(path):return next((x for x in path.strip('/').split('/') if x in tags),None)
for b in batches:
 for t in ['trivy','grype','osv']:
  s=json.loads((S/'raw'/f'{b}.{t}.status').read_text())
  ok=s['rc'] in ((0,1) if t=='osv' else (0,))
  for m in man:
   if m['batch']==b:state[m['tag'],t]='ok' if ok else f"rc{s['rc']}"
  if not ok:continue
  d=json.load(gzip.open(S/'raw'/f'{b}.{t}.json.gz'))
  if t=='trivy':
   for r in d.get('Results',[]):
    for p in r.get('Packages') or []:
     k=tag_of(p.get('FilePath',''));k and pk[k,t].add(p['Name']+'@'+p['Version'])
    for v in r.get('Vulnerabilities') or []:
     k=tag_of(v.get('PkgPath',''))
     if k:alerts[k,t].update([v['VulnerabilityID'],*v.get('VendorIDs',[])])
  elif t=='grype':
   for mm in d.get('matches',[]):
    for loc in mm['artifact']['locations']:
     k=tag_of(loc['path'])
     if k:alerts[k,t].update([mm['vulnerability']['id'],*[x['id'] for x in mm.get('relatedVulnerabilities',[])]]);pk[k,t].add(mm['artifact']['name']+'@'+mm['artifact']['version'])
  else:
   for r in d.get('results',[]):
    k=tag_of(r['source']['path'])
    if not k:continue
    for p in r['packages']:
     pk[k,t].add(p['package']['name']+'@'+p['package'].get('version',''))
     for v in p.get('vulnerabilities',[]):alerts[k,t].update([v['id'],*v.get('aliases',[])])
out=[]
for m in man:
 r=dict(m)
 for t in ['trivy','grype','osv']:
  r[t+'_status']=state.get((m['tag'],t),'pending');r[t+'_ids']='|'.join(sorted(alerts[m['tag'],t]));r[t+'_packages']='|'.join(sorted(pk[m['tag'],t]))
 out.append(r)
with open(root/f'pilot/results/redhat_scan_{sys.argv[2]}.csv','w') as fh:
 w=csv.DictWriter(fh,fieldnames=list(out[0]));w.writeheader();w.writerows(out)
print('jars',len(man),'batches',len(batches),collections.Counter(v for v in state.values()))

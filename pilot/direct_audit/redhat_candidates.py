"""Find Red Hat Maven builds (version contains 'redhat') that OSV Maven advisories mark as affected.
Step 1 (meta): fetch maven-metadata.xml from maven.repository.redhat.com/ga for every GA in OSV Maven DB.
Step 2 (flag): emit (GA, redhat version, advisory, CVE) rows where the version is in an affected range."""
import sys,json,zipfile,re,csv,collections,urllib.request,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import mvnver
root=Path.cwd();W=root/'pilot/work/redhat';M=W/'meta';M.mkdir(parents=True,exist_ok=True)
REPO='https://maven.repository.redhat.com/ga/'
z=zipfile.ZipFile(root/'pilot/work/direct_audit/latest/osv/osv-scalibr/Maven/all.zip')
advs=[json.loads(z.read(n)) for n in z.namelist()]
by_ga=collections.defaultdict(list)
for d in advs:
 for a in d.get('affected',[]):
  if a.get('package',{}).get('ecosystem')=='Maven':by_ga[a['package']['name']].append(d)
def fetch(ga):
 g,a=ga.split(':',1);f=M/f'{g}__{a}.xml';miss=M/f'{g}__{a}.404'
 if f.exists() or miss.exists():return
 url=REPO+g.replace('.','/')+'/'+a+'/maven-metadata.xml'
 for attempt in range(3):
  try:
   f.write_bytes(urllib.request.urlopen(url,timeout=30).read());return
  except urllib.error.HTTPError as e:
   if e.code==404:miss.write_text('');return
   time.sleep(2)
  except Exception:time.sleep(2)
if sys.argv[1]=='meta':
 with ThreadPoolExecutor(8) as ex:list(ex.map(fetch,sorted(by_ga)))
 print('metadata files',len(list(M.glob('*.xml'))),'404',len(list(M.glob('*.404'))),'missing',sum(not (M/f"{ga.replace(':','__',1)}.xml").exists() and not (M/f"{ga.replace(':','__',1)}.404").exists() for ga in by_ga))
else:
 rows=[];stats=collections.Counter()
 for ga,ds in sorted(by_ga.items()):
  f=M/f"{ga.replace(':','__',1)}.xml"
  if not f.exists():continue
  vers=re.findall(r'<version>\s*([^<\s]+)\s*</version>',f.read_text(errors='replace'))
  rh=[v for v in dict.fromkeys(vers) if 'redhat' in v.lower()]
  stats['ga_with_metadata']+=1;stats['ga_with_redhat']+=bool(rh);stats['redhat_versions']+=len(rh)
  for v in rh:
   base=re.sub(r'[.-]redhat[-_.]?\d*$','',v,flags=re.I)
   for d in ds:
    if mvnver.affected(d,ga,v):
     cves=sorted({x for x in [d['id'],*d.get('aliases',[])] if x.startswith('CVE-')})
     fixed=sorted({ev['fixed'] for a in d['affected'] if a.get('package',{}).get('name')==ga for r in a.get('ranges') or [] for ev in r.get('events',[]) if 'fixed' in ev},key=mvnver.key)
     rows.append(dict(ga=ga,redhat_version=v,base_version=base,advisory=d['id'],cves='|'.join(cves),upstream_fixed='|'.join(fixed),base_affected=mvnver.affected(d,ga,base),published=d.get('published','')[:10]))
 out=root/'pilot/results/redhat_flagged.csv'
 with out.open('w') as fh:
  w=csv.DictWriter(fh,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 print(dict(stats),'flagged pairs',len(rows),'distinct builds',len({(r['ga'],r['redhat_version']) for r in rows}),'GAs',len({r['ga'] for r in rows}),'CVEs',len({c for r in rows for c in r['cves'].split('|') if c}))

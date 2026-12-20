"""Fetch Red Hat CSAF VEX for every CVE in redhat_flagged.csv and join Red Hat's per-component status
(maven purl g:a@version) with each flagged (build, CVE) pair."""
import sys,csv,json,gzip,re,collections,urllib.request,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote
root=Path.cwd();V=root/'pilot/work/redhat/vex';V.mkdir(parents=True,exist_ok=True)
rows=list(csv.DictReader(open(root/'pilot/results/redhat_flagged.csv')))
cves=sorted({c for r in rows for c in r['cves'].split('|') if c})
def fetch(c):
 f=V/f'{c.lower()}.json.gz';miss=V/f'{c.lower()}.404'
 if f.exists() or miss.exists():return
 url=f'https://security.access.redhat.com/data/csaf/v2/vex/{c.split("-")[1]}/{c.lower()}.json'
 for attempt in range(3):
  try:
   req=urllib.request.Request(url,headers={'Accept-Encoding':'gzip'})
   with urllib.request.urlopen(req,timeout=120) as r:
    data=r.read()
    if r.headers.get('Content-Encoding')!='gzip':data=gzip.compress(data)
   json.loads(gzip.decompress(data));f.write_bytes(data);return
  except urllib.error.HTTPError as e:
   if e.code==404:miss.write_text('');return
   time.sleep(3)
  except Exception:time.sleep(3)
def statuses(c):
 """map 'g:a@v' -> set(status) from one VEX file"""
 f=V/f'{c.lower()}.json.gz'
 if not f.exists():return None
 d=json.loads(gzip.decompress(f.read_bytes()))
 purl={}
 def walk(b):
  for x in b.get('branches',[]):walk(x)
  p=b.get('product')
  if p:
   u=(p.get('product_identification_helper') or {}).get('purl','')
   if u.startswith('pkg:maven/'):
    m=re.match(r'pkg:maven/([^/]+)/([^@?]+)@([^?]+)',unquote(u))
    if m:purl[p['product_id']]=f'{m[1]}:{m[2]}@{m[3]}'
 for b in d.get('product_tree',{}).get('branches',[]):walk(b)
 rel={r['full_product_name']['product_id']:r['product_reference'] for r in d.get('product_tree',{}).get('relationships',[])}
 out=collections.defaultdict(set)
 for v in d.get('vulnerabilities',[]):
  for st,ids in (v.get('product_status') or {}).items():
   for i in ids:
    k=purl.get(rel.get(i,i))
    if k:out[k].add(st)
 return out
if sys.argv[1]=='fetch':
 with ThreadPoolExecutor(8) as ex:list(ex.map(fetch,cves))
 print('cves',len(cves),'vex',len(list(V.glob('*.json.gz'))),'404',len(list(V.glob('*.404'))))
else:
 cache={}
 for r in rows:
  sts=[]
  for c in [x for x in r['cves'].split('|') if x]:
   if c not in cache:cache[c]=statuses(c)
   s=cache[c]
   if s is None:sts.append('no_vex');continue
   k=f"{r['ga']}@{r['redhat_version']}"
   sts.append('|'.join(sorted(s[k])) if k in s else 'vex_no_component')
  r['redhat_status']=';'.join(sts) if sts else 'no_cve'
 with open(root/'pilot/results/redhat_flagged_vex.csv','w') as fh:
  w=csv.DictWriter(fh,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 print(collections.Counter(r['redhat_status'] for r in rows).most_common(12))

import csv,tarfile,io,urllib.request,concurrent.futures,re,zipfile,hashlib
from pathlib import Path
W=Path('pilot/work/direct_audit/source');W.mkdir(exist_ok=True)
rows=list(csv.DictReader(open('pilot/results/census_s2_debian_auto.csv')))
def audit(i_r):
 i,r=i_r;s=r['src_pkg'];v=r['post_deb_ver'].split(':')[-1];f=f'{s}_{v}.debian.tar.xz';path=(s[:4] if s.startswith('lib') else s[0])+'/'+s+'/'+f
 url='';raw=None
 for base in ['https://deb.debian.org/debian/pool/main/','https://deb.debian.org/debian-security/pool/updates/main/']:
  url=base+path
  try:
   if (W/f).exists():raw=(W/f).read_bytes()
   else:
    raw=urllib.request.urlopen(url,timeout=8).read();(W/f).write_bytes(raw);(W/(f+'.url')).write_text(url)
   url=(W/(f+'.url')).read_text();break
  except OSError:continue
 row=dict(case=f'd{i:02}',cve=r['cve'],source=url if raw else '',source_sha256=hashlib.sha256(raw).hexdigest() if raw else '',named_patches='',changed_classes_in_patch='')
 if not raw:return row
 with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
  items={p.name.removeprefix('./'):p for p in tf if p.isfile()}
  series=items.get('debian/patches/series')
  if not series:return row
  patches=[];classes=set()
  for line in tf.extractfile(series).read().decode(errors='replace').splitlines():
   name=line.partition('#')[0].strip().split();p=items.get('debian/patches/'+name[0]) if name else None
   if not p:continue
   data=tf.extractfile(p).read().decode(errors='replace')
   if r['cve'].lower() not in (p.name+data).lower():continue
   patches.append(p.name)
   for path in re.findall(r'^\+\+\+\s+(\S+\.java)(?=\s|$)',data,re.M):
    classes.add(path[:-5]+'.class')
  with zipfile.ZipFile(r['pre_jar']) as a,zipfile.ZipFile(r['post_jar']) as b:
   names={n for n in b.namelist() if n.endswith('.class') and any(x.endswith('/'+n) for x in classes)}
   changed=sorted(n for n in names if n not in a.namelist() or a.read(n)!=b.read(n))
  row.update(named_patches='|'.join(patches),changed_classes_in_patch='|'.join(changed))
 return row
with concurrent.futures.ThreadPoolExecutor(4) as ex:result=list(ex.map(audit,enumerate(rows)))
with open('pilot/results/direct_audit_source_patches.csv','w') as f:
 w=csv.DictWriter(f,fieldnames=result[0]);w.writeheader();w.writerows(result)

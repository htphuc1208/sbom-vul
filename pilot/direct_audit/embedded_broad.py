"""Broad embedded-library probe over the 514 Maven uber/shaded JARs.
Reference: every g__a__v.jar already cached in the repo (upstream library releases).
A reference GA counts as embedded in an outer JAR when >=MIN_CLASSES of its top-level class
paths appear (possibly under a relocation prefix) and they cover >=MIN_COV of one released
version. Scanner detection is read from the latest-tool inventory (Syft 1.58, Trivy 0.77,
OSV-Scanner 2.8) at three strictness levels: exact GA, same artifactId, same groupId."""
import csv,json,zipfile,collections,re,random,sys
from pathlib import Path
root=Path.cwd();W=root/'pilot/work';res=root/'pilot/results'
MIN_CLASSES,MIN_COV,MIN_SEGS=10,0.30,3
def keep(n):
 return n.endswith('.class') and '$' not in n and not n.startswith('META-INF/') and not n.endswith(('module-info.class','package-info.class'))
def parse(p):
 parts=p.stem.split('__')
 return (parts[0],parts[1],parts[2]) if len(parts)==3 else None
uber=[e for e in json.loads((W/'direct_audit/latest/inputs.json').read_text()) if e['tag'].startswith('j')]
uber_ga={':'.join(parse(Path(e['source']))[:2]) for e in uber}
ref_dirs=['prod_watchlist/cache/jars','prod_watchlist/hub_cache/jars','prod_watchlist/clean_500_jars','census_s1/cache/jars','census_s3/ondemand_cache/jars','real_corpus/refs']
refs=collections.defaultdict(dict)   # ga -> version -> frozenset(classes)
seen=set()
for d in ref_dirs:
 for p in sorted((W/d).glob('*.jar')):
  g=parse(p)
  if not g or p.name.endswith(('-sources.jar','-javadoc.jar')) or p.name in seen:continue
  seen.add(p.name);ga=g[0]+':'+g[1]
  try:
   with zipfile.ZipFile(p) as z:cl=frozenset(n for n in z.namelist() if keep(n))
  except Exception:continue
  if len(cl)>=MIN_CLASSES:refs[ga][g[2]]=cl
index=collections.defaultdict(set);size={ga:len(frozenset().union(*vs.values())) for ga,vs in refs.items()}
for ga,vs in refs.items():
 for cl in vs.values():
  for c in cl:index[c].add(ga)
print('reference GAs',len(refs),'versions',sum(len(v) for v in refs.values()),'class paths',len(index),file=sys.stderr)
def affinity(ga,segs):
 g=ga.split(':')[0].split('.');n=0
 for a,b in zip(g,segs):
  if a!=b:break
  n+=1
 return n
inv={r['tag']:r for r in csv.DictReader(open(res/'direct_audit_inventory.csv'))}
osv_ga=set()
with zipfile.ZipFile(W/'direct_audit/latest/osv/osv-scalibr/Maven/all.zip') as z:
 for n in z.namelist():
  for a in json.loads(z.read(n)).get('affected',[]):
   if a.get('package',{}).get('ecosystem')=='Maven':osv_ga.add(a['package']['name'])
rows=[];per_jar=[]
for e in uber:
 g,a,v=parse(Path(e['source']));outer=g+':'+a
 with zipfile.ZipFile(root/e['source']) as z:
  names=z.namelist();classes=[n for n in names if keep(n)]
  props=set()
  for n in names:
   if n.endswith('/pom.properties') and n.startswith('META-INF/maven/'):
    vals=dict(re.findall(r'^\s*(groupId|artifactId|version)\s*=\s*(.*?)\s*$',z.read(n).decode(errors='replace'),re.M))
    props.add((vals.get('groupId',''),vals.get('artifactId',''),vals.get('version','')))
 cand={}
 for c in classes:
  segs=c.split('/')
  for k in range(0,len(segs)-MIN_SEGS+1):
   s='/'.join(segs[k:])
   if s in index:
    gas=index[s];best=max(affinity(x,segs[k:]) for x in gas)
    # unrelocated class under the outer artifact's own groupId: first-party code, not an embedded library
    if k==0 and affinity(outer,segs)==len(g.split('.')) and affinity(outer,segs)>=best:gas={outer};best=99
    cand[c]=(k,'/'.join(segs[:k]),s,[x for x in gas if best==99 or affinity(x,segs[k:])==best]);break
 total=collections.Counter(x for k,p,s,gas in cand.values() for x in gas)
 assigned=collections.defaultdict(list)
 for c,(k,p,s,gas) in cand.items():
  # ties: prefer the most specific reference (share of its classes present), so fat bundles do not absorb their contents
  assigned[max(gas,key=lambda x:(total[x]/size.get(x,total[x]),total[x],x))].append((p,s))
 found=0
 for ga,items in assigned.items():
  if len(items)<MIN_CLASSES or ga==outer:continue
  sufs={s for p,s in items};cov,bestv=max((len(sufs&cl)/len(cl),ver) for ver,cl in refs[ga].items())
  if cov<MIN_COV:continue
  rg,ra=ga.split(':');og=g
  first=rg==og or rg.startswith(og+'.') or og.startswith(rg+'.') or (rg.split('.')[:3]==og.split('.')[:3] and min(len(rg.split('.')),len(og.split('.')))>=3)
  prefix=collections.Counter(p for p,s in items).most_common(1)[0][0]
  r=dict(tag=e['tag'],outer=outer+':'+v,outer_classes=len(classes),embedded_ga=ga,first_party=first,matched_classes=len(items),coverage=round(cov,3),closest_ref_version=bestv,relocation_prefix=prefix,relocated=bool(prefix),
         pom_props_exact='|'.join(sorted(x[2] for x in props if x[0]==rg and x[1]==ra)),pom_props_artifact=any(x[1]==ra for x in props),ga_in_osv=ga in osv_ga)
  for t in ['syft','trivy','osv']:
   pk=[x.rpartition('@')[0] for x in inv[e['tag']][t+'_packages'].split('|') if x]
   r[t+'_status']=inv[e['tag']][t+'_status']
   r[t]=('exact' if ga in pk else 'artifact' if any(x.split(':')[-1]==ra for x in pk) else 'group' if any(x.split(':')[0]==rg for x in pk if ':' in x) else 'absent')
  rows.append(r);found+=1
 per_jar.append(dict(tag=e['tag'],outer=outer,classes=len(classes),matched_any=len(cand),embedded=found))
with open(res/'direct_audit_embedded_broad.csv','w') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
tp=[r for r in rows if not r['first_party']]
print('uber jars',len(uber),'components',len(rows),'third-party',len(tp),'jars with third-party',len({r['tag'] for r in tp}),file=sys.stderr)

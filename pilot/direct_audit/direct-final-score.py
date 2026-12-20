import json,gzip,csv,zipfile,re,collections,hashlib
from pathlib import Path
from urllib.parse import unquote
BASE=Path('pilot/work/direct_audit');W=BASE/'latest';out=Path('pilot/results')
manifest=json.loads((W/'inputs.json').read_text());meta={e['tag']:e for e in manifest}
groups=collections.defaultdict(list)
for e in manifest:groups[e['batch']].append(e['tag'])
packages=collections.defaultdict(set);alerts=collections.defaultdict(set);states={}
def put(tool,path,package,vulns=()):
 segments=path.strip('/').split('/')
 tag=next((x for x in segments if x in tags),None)
 if not tag:return
 packages[tag,tool].add(package)
 for v in vulns:alerts[tag,tool].add((package,v))
for t in ['syft','trivy','grype','osv']:
 groups=collections.defaultdict(list)
 for e in (json.loads((W/'grype-inputs.json').read_text()) if t=='grype' and (W/'grype-inputs.json').exists() else manifest):groups[e['batch']].append(e['tag'])
 for batch,tags in groups.items():
  p=W/'raw'/f'{batch}.{t}.json.gz';s=W/'raw'/f'{batch}.{t}.status'
  if not s.exists():continue
  rc=json.loads(s.read_text())['rc']
  if rc not in ([0,1] if t=='osv' else [0]): 
   for tag in tags:states[tag,t]=f'rc{rc}'
   continue
  d=json.load(gzip.open(p))
  for tag in tags:states[tag,t]='ok'
  if t=='trivy':
   for r in d.get('Results',[]):
    for a in r.get('Packages',[]):put(t,a.get('FilePath',''),a['Name']+'@'+a['Version'])
    for v in r.get('Vulnerabilities',[]):put(t,v.get('PkgPath',''),v['PkgName']+'@'+v['InstalledVersion'],[v['VulnerabilityID']])
  if t=='osv':
   for r in d.get('results',[]):
    for a in r['packages']:
     v={v for item in a.get('vulnerabilities',[]) for v in [item['id'],*item.get('aliases',[])]}
     put(t,r['source']['path'],a['package']['name']+'@'+a['package'].get('version',''),v)
  if t in ('syft','grype'):
   items=[(a,[]) for a in d.get('artifacts',[])]+[(m['artifact'],[m['vulnerability']['id'],*[v['id'] for v in m.get('relatedVulnerabilities',[])]]) for m in d.get('matches',[])]
   for a,v in items:
    ga=unquote(a.get('purl','').removeprefix('pkg:maven/').split('@')[0]).replace('/',':') or a['name']
    for loc in a['locations']:put(t,loc['path'],ga+'@'+a['version'],v)
def save(name,rows):
 with (out/f'direct_audit_{name}.csv').open('w') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
targets={
 'org.ow2.asm:asm':('org/objectweb/asm','ClassReader ClassWriter MethodVisitor'),
 'com.google.guava:guava':('com/google/common','collect/ImmutableList collect/ImmutableMap base/Preconditions'),
 'com.fasterxml.jackson.core:jackson-databind':('com/fasterxml/jackson/databind','ObjectMapper JsonNode ObjectReader'),
 'io.netty:netty-buffer':('io/netty/buffer','ByteBuf ByteBufAllocator Unpooled'),
 'org.apache.zookeeper:zookeeper':('org/apache/zookeeper','ZooKeeper Watcher ClientCnxn')}
signatures={}
for ga,(path,keys) in targets.items():
 a=ga.split(':')[1];ref=next((BASE/'controls').glob(a+'-*.jar'))
 with zipfile.ZipFile(ref) as z:
  names={n for n in z.namelist() if n.startswith(path+'/') and n.endswith('.class') and '$' not in n}
 keys=[f'{path}/{k}.class' for k in keys.split()];assert set(keys)<=names
 signatures[ga]=names,keys
findings=[];inventory=[]
for e in manifest:
 tag=e['tag'];r=dict(e)
 for t in ['syft','trivy','osv','grype']:
  r[t+'_status']=states.get((tag,t),'pending');r[t+'_packages' if t!='grype' else 'grype_matched_packages']='|'.join(sorted(packages[tag,t]))
 inventory.append(r)
 if tag[0] not in 'jc':continue
 with zipfile.ZipFile(e['source']) as z:
  names=set(z.namelist())
  for ga,(refs,keys) in signatures.items():
   outer=':'.join(Path(e['source']).stem.split('__')[:2])
   if outer==ga:continue
   for first in sorted(x for x in names if x==keys[0] or x.endswith('/'+keys[0])):
    prefix=first[:-len(keys[0])]
    if prefix.startswith('META-INF/versions/'):continue
    matches=sorted(n for n in refs if prefix+n in names)
    if len(matches)<10 or not all(prefix+k in names and z.read(prefix+k)[:4]==b'\xca\xfe\xba\xbe' for k in keys):continue
    row=dict(tag=tag,jar=e['name'],ga=ga,prefix=prefix,matched_class_paths=len(matches),markers='|'.join(keys))
    props=[]
    for path in names:
     if not path.endswith('/pom.properties'):continue
     vals=dict(re.findall(r'^\s*(groupId|artifactId|version)\s*=\s*(.*?)\s*$',z.read(path).decode(errors='replace'),re.M))
     if vals.get('groupId','')+':'+vals.get('artifactId','')==ga:props.append(vals.get('version',''))
    row['pom_properties_versions']='|'.join(sorted(set(props)))
    for t in ['syft','trivy','osv']:
     gas={x.split('@')[0] for x in packages[tag,t]};aid=ga.split(':')[-1]
     row[t+'_versions']='|'.join(sorted(x.partition('@')[2] for x in packages[tag,t] if x.partition('@')[0]==ga))
     row[t]='exact' if ga in gas else 'artifact_only' if any(x.split(':')[-1]==aid for x in gas) else 'absent' if states.get((tag,t))=='ok' else 'unknown'
    findings.append(row)
save('inventory',inventory);save('components',findings)
rows=list(csv.DictReader(open('pilot/results/census_s2_debian_auto.csv')))
cases=[(f'd{i:02}',r['cve'],r['ga'],r['src_pkg'],r['release']) for i,r in enumerate(rows)]+[('u-'+a,'CVE-2023-6378','ch.qos.logback:logback-'+a,'logback','noble') for a in ['core','classic']]+[('u-tomcat','CVE-2023-44487','org.apache.tomcat:tomcat-coyote','tomcat9','jammy')]
back=[]
for tag,cve,ga,src,dist in cases:
 r=dict(case=tag,cve=cve,ga=ga,src=src,release=dist)
 for side in ['pre','post']:
  n=tag+('' if tag[0]=='d' else '-')+side
  for t in ['trivy','osv','grype']:
   status=states.get((n,t),'pending'); hits={a for a,v in alerts[n,t] if v==cve}
   r[t+'_'+side]=('alert' if hits else 'no_alert') if status=='ok' else status
   if t!='grype':r[t+'_'+side+'_inventory']='|'.join(sorted(packages[n,t]))
   r[t+'_'+side+'_match']='|'.join(sorted(hits))
  oskey=n if tag[0]=='d' or tag=='u-tomcat' else 'u-logback-'+side
  fp=W/'raw'/f'{oskey}.distro.json.gz'
  rs=json.load(gzip.open(fp)).get('Results',[]) if fp.exists() else []
  pk=[p for x in rs for p in x.get('Packages',[]) if p.get('SrcName')==src or p['Name']==src]
  r['distro_'+side]=('alert' if any(v['VulnerabilityID']==cve for x in rs for v in x.get('Vulnerabilities',[])) else 'no_alert') if pk else 'unavailable'
  combined=W/'raw'/f'{oskey}.combined.json.gz'
  results=json.load(gzip.open(combined)).get('Results',[]) if combined.exists() and combined.stat().st_size > 40 else []
  hits=[(x.get('Class',''),v.get('PkgName','')) for x in results for v in x.get('Vulnerabilities',[]) if v['VulnerabilityID']==cve]
  r['combined_'+side]=('alert' if hits else 'no_alert') if any(x.get('Class')=='os-pkgs' and x.get('Packages') for x in results) else 'unavailable'
  r['combined_'+side+'_matches']='|'.join(sorted(set(':'.join(h) for h in hits)))
  if side=='post':
   docs=list((BASE/'roots'/oskey/'usr/share/doc').glob('*/changelog.Debian.gz'))
   r['post_changelog_top_entry_names_cve']=any(cve.lower() in re.split(r'\n -- ',gzip.open(f,'rt',errors='replace').read(),1)[0].lower() for f in docs if f.is_file())
 pre=meta[tag+('' if tag.startswith('d') else '-')+'pre'];post=meta[tag+('' if tag.startswith('d') else '-')+'post']
 with zipfile.ZipFile(pre['source']) as z1,zipfile.ZipFile(post['source']) as z2:
  classes=lambda z:{x.filename:x.CRC for x in z.infolist() if x.filename.endswith('.class')}
  a,b=classes(z1),classes(z2);r['changed_class_entries']=sum(a.get(k)!=b.get(k) for k in a.keys()|b.keys())
 back.append(r)
save('backports',back)

netty=[]
for tag in ['netty-upstream','flink-18.0','flink-19.0','flink-20.0']:
 row={'jar':meta[tag]['name'],'sha256':meta[tag]['sha256']}
 for t in ['trivy','osv','grype']:
  row[t+'_status']=states.get((tag,t),'pending')
  row[t+'_target_cve']=any(v=='CVE-2025-55163' for a,v in alerts[tag,t])
  row[t+'_any_advisory']=bool(alerts[tag,t])
 netty.append(row)
save('netty',netty)

"""Verify Red Hat Maven backports at bytecode level.
cases: A = Red Hat VEX says the exact build is 'fixed' (OSV says affected); B = Red Hat says 'known_affected' (control).
For each (build, CVE): download RH jar + upstream jar of the same base version, collect classes touched by the
upstream fix commit(s) referenced by the advisory, and compare javap -c -p output (constant-pool indices removed).
Control classes (not touched by the fix) estimate rebuild noise."""
import sys,csv,json,re,zipfile,random,subprocess,urllib.request,time,collections,hashlib
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import mvnver
root=Path.cwd();W=root/'pilot/work/redhat'
J=W/'jars';U=W/'upstream';P=W/'patches'
for d in (J,U,P):d.mkdir(parents=True,exist_ok=True)
JAVAP='/home/phucht/project/sbom/experiments/osgi-edge-recovery/.work/jdk/jdk-17.0.20.1+1/bin/javap'
RH='https://maven.repository.redhat.com/ga/';MC='https://repo1.maven.org/maven2/'
osv={}
with zipfile.ZipFile(root/'pilot/work/direct_audit/latest/osv/osv-scalibr/Maven/all.zip') as z:
 for n in z.namelist():d=json.loads(z.read(n));osv[d['id']]=d
def get(url,dest):
 if dest.exists():return dest.stat().st_size>0
 miss=Path(str(dest)+'.404')
 if miss.exists():return False
 for a in range(3):
  try:
   data=urllib.request.urlopen(url,timeout=60).read();dest.write_bytes(data);return True
  except urllib.error.HTTPError as e:
   if e.code in (404,410):miss.write_text('');return False
   time.sleep(3)
  except Exception:time.sleep(3)
 return False
def cases():
 rows=list(csv.DictReader(open(root/'pilot/results/redhat_flagged_vex.csv')))
 out={}
 for r in rows:
  st=r['redhat_status']
  grp='A_fixed' if 'fixed' in st else 'B_affected' if st=='known_affected' else None
  if not grp:continue
  for c in r['cves'].split('|'):
   k=(r['ga'],r['redhat_version'],c)
   o=out.setdefault(k,dict(group=grp,ga=r['ga'],redhat_version=r['redhat_version'],base_version=r['base_version'],cve=c,advisories=set(),upstream_fixed=set()))
   o['advisories'].add(r['advisory']);o['upstream_fixed'].update(x for x in r['upstream_fixed'].split('|') if x)
 return list(out.values())
def jarname(ga,v):g,a=ga.split(':');return f'{g}__{a}__{v}.jar'
def jarurl(base,ga,v):g,a=ga.split(':');return f"{base}{g.replace('.','/')}/{a}/{v}/{a}-{v}.jar"
def upstream_candidates(v):
 b=re.sub(r'[.-]redhat[-_.]?\d*$','',v,flags=re.I);nosp=re.sub(r'[.-]SP\d+$','',b,flags=re.I)
 c=[b,nosp]
 if nosp.endswith('.Final'):c.append(nosp[:-6])
 else:c.append(nosp+'.Final')
 if nosp.endswith('.jre'):c.append(nosp[:-4]+'-jre')
 return list(dict.fromkeys(c))
GH=re.compile(r'https://github\.com/([^/]+)/([^/]+)/(commit|pull)/([0-9a-fA-F]{7,40}|\d+)')
def fix_refs(advs):
 refs=[]
 for a in advs:
  for r in osv[a].get('references',[]):
   m=GH.match(r['url'])
   if m:refs.append((m[1],m[2],m[3],m[4],r.get('type','')))
 # prefer commits typed FIX, then any commit, then PRs
 refs=sorted(set(refs),key=lambda x:(x[2]!='commit',x[4]!='FIX'))
 return refs
def patch_classes(o,r,kind,ident):
 f=P/f'{o}__{r}__{kind}__{ident}.patch'
 if not get(f'https://github.com/{o}/{r}/{kind}/{ident}.patch',f):return None
 files=re.findall(r'^\+\+\+ b/(\S+\.java)$',f.read_text(errors='replace'),re.M)
 cls=set()
 for p in files:
  if '/test/' in p or p.split('/')[-1].endswith('Test.java'):continue
  m=re.search(r'(?:src/main/java|src/java|java/main|src)/(.+)\.java$',p)
  cls.add((m[1] if m else p[:-5]))
 return cls
def javap(jar,classes):
 if not classes:return {}
 out={}
 for i in range(0,len(classes),150):
  chunk=classes[i:i+150]
  r=subprocess.run([JAVAP,'-c','-p','-cp',str(jar),*[c.replace('/','.') for c in chunk]],capture_output=True,text=True,timeout=600)
  cur=None;buf=[]
  for line in r.stdout.splitlines():
   if line.startswith('Compiled from'):
    if cur is not None:out[cur]='\n'.join(buf)
    cur=None;buf=[];continue
   if cur is None:
    m=re.match(r'^(?:[\w ]*?)(?:class|interface|enum|record|@interface) ([\w.$]+)',line)
    if m:cur=m[1].replace('.','/')
   buf.append(re.sub(r'#\d+(?:,\s*\d+)?','#',line).strip())
  if cur is not None:out[cur]='\n'.join(buf)
 return out
def compare(c):
 res=dict(c);res['advisories']='|'.join(sorted(c['advisories']));res['upstream_fixed']='|'.join(sorted(c['upstream_fixed'],key=mvnver.key))
 rj=J/jarname(c['ga'],c['redhat_version'])
 if not get(jarurl(RH,c['ga'],c['redhat_version']),rj):res['verdict']='no_redhat_jar';return res
 res['redhat_jar_sha256']=hashlib.sha256(rj.read_bytes()).hexdigest()
 up=None
 for v in upstream_candidates(c['redhat_version']):
  uj=U/jarname(c['ga'],v)
  if get(jarurl(MC,c['ga'],v),uj):up=(v,uj);break
 if not up:res['verdict']='no_upstream_jar';return res
 res['upstream_version']=up[0]
 refs=fix_refs(c['advisories']);fixcls=set();used=[]
 for o,r,kind,ident,typ in refs:
  cl=patch_classes(o,r,kind,ident)
  if cl:fixcls|=cl;used.append(f'{o}/{r}/{kind}/{ident}')
  if kind=='commit' and cl and typ=='FIX':pass
 res['fix_refs']='|'.join(used)
 if not used:res['verdict']='no_fix_patch';return res
 with zipfile.ZipFile(rj) as a,zipfile.ZipFile(up[1]) as b:
  na={n[:-6] for n in a.namelist() if n.endswith('.class') and not n.startswith('META-INF/')}
  nb={n[:-6] for n in b.namelist() if n.endswith('.class') and not n.startswith('META-INF/')}
 both=na&nb
 tgt=sorted(x for x in both if x in fixcls or any(x.startswith(f+'$') for f in fixcls))
 res['fix_classes_in_patch']=len(fixcls);res['fix_classes_in_both']=len(tgt)
 res['fix_classes_only_redhat']=len([x for x in na-nb if x in fixcls])
 if not tgt and not res['fix_classes_only_redhat']:res['verdict']='fix_classes_absent';return res
 rnd=random.Random(c['ga']+c['redhat_version']);ctl=sorted(both-set(tgt));ctl=rnd.sample(ctl,min(60,len(ctl)))
 A=javap(rj,tgt+ctl);B=javap(up[1],tgt+ctl)
 diff_t=[x for x in tgt if A.get(x)!=B.get(x)];diff_c=[x for x in ctl if A.get(x)!=B.get(x)]
 res['fix_classes_differ']=len(diff_t);res['control_classes']=len(ctl);res['control_differ']=len(diff_c)
 res['differing_fix_classes']='|'.join(diff_t[:8])
 noise=len(diff_c)/len(ctl) if ctl else 0
 if noise>0.10:res['verdict']='noisy_rebuild'
 elif diff_t or res['fix_classes_only_redhat']:res['verdict']='patched'
 else:res['verdict']='unpatched'
 return res
def random_cases(n):
 rows=[r for r in csv.DictReader(open(root/'pilot/results/redhat_flagged.csv')) if r['cves']]
 pairs={}
 for r in rows:
  for c in r['cves'].split('|'):
   o=pairs.setdefault((r['ga'],r['redhat_version'],c),dict(group='C_random',ga=r['ga'],redhat_version=r['redhat_version'],base_version=r['base_version'],cve=c,advisories=set(),upstream_fixed=set(),published=r['published']))
   o['advisories'].add(r['advisory']);o['upstream_fixed'].update(x for x in r['upstream_fixed'].split('|') if x);o['published']=min(o['published'],r['published'])
 keys=sorted(pairs);rnd=random.Random(20261220)
 print('population pairs',len(keys),file=sys.stderr)
 return [pairs[k] for k in rnd.sample(keys,n)]
def last_modified(c):
 g,a=c['ga'].split(':')
 try:
  req=urllib.request.Request(jarurl(RH,c['ga'],c['redhat_version']),method='HEAD')
  with urllib.request.urlopen(req,timeout=30) as r:return r.headers.get('Last-Modified','')
 except Exception:return ''
if __name__=='__main__' and sys.argv[1:2]==['random']:
 cs=random_cases(int(sys.argv[2]))
 def job(c):
  r=compare(c);r['jar_last_modified']=last_modified(c);return r
 with ThreadPoolExecutor(6) as ex:out=list(ex.map(job,cs))
 keys=list(dict.fromkeys(k for r in out for k in r))
 with open(root/'pilot/results/redhat_backport_verify_random.csv','w') as fh:
  w=csv.DictWriter(fh,fieldnames=keys);w.writeheader();w.writerows(out)
 print(collections.Counter(r['verdict'] for r in out))
 sys.exit()
if __name__=='__main__':
 cs=cases();print('cases',collections.Counter(c['group'] for c in cs),file=sys.stderr)
 with ThreadPoolExecutor(6) as ex:out=list(ex.map(compare,cs))
 keys=list(dict.fromkeys(k for r in out for k in r))
 with open(root/'pilot/results/redhat_backport_verify.csv','w') as fh:
  w=csv.DictWriter(fh,fieldnames=keys);w.writeheader();w.writerows(out)
 for g in ['A_fixed','B_affected']:
  print(g,collections.Counter(r['verdict'] for r in out if r['group']==g))

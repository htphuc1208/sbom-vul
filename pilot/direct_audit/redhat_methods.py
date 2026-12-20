"""Method-level check for rows whose fix classes differ between the Red Hat build (RH) and upstream base (U).
Download the first upstream fixed release (F) on the same branch and compare per-method javap bodies.
adopts_upstream_fix: some method in a fix class differs RH vs U and is identical to F (RH carries upstream's fixed code)."""
import sys,csv,re,subprocess,zipfile,collections
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import mvnver,redhat_verify as rv
root=Path.cwd()
def methods(jar,classes):
 out=collections.defaultdict(dict)
 for i in range(0,len(classes),150):
  r=subprocess.run([rv.JAVAP,'-c','-p','-cp',str(jar),*[c.replace('/','.') for c in classes[i:i+150]]],capture_output=True,text=True,timeout=600)
  cls=None;sig=None;body=[]
  def flush():
   if cls and sig is not None:out[cls][sig]='\n'.join(body)
  for line in r.stdout.splitlines():
   m=re.match(r'^(?:[\w ]*?)(?:class|interface|enum|record|@interface) ([\w.$]+)',line)
   if m and not line.startswith(' '):flush();cls=m[1].replace('.','/');sig=None;body=[];continue
   if re.match(r'^  \S',line):flush();sig=re.sub(r'\s+',' ',line.strip());body=[];continue
   if sig is not None and line.startswith('    '):body.append(re.sub(r'#\d+(?:,\s*\d+)?','#',line).strip())
  flush()
 return out
def fixed_release(row):
 base=row['upstream_version'];cands=[v for v in row['upstream_fixed'].split('|') if v and mvnver.cmp(v,base)>0]
 return min(cands,key=mvnver.key) if cands else None
def check(row):
 res={k:row[k] for k in ['group','ga','redhat_version','upstream_version','cve','verdict']}
 f=fixed_release(row)
 if not f:res['method_verdict']='no_fixed_release';return res
 g,a=row['ga'].split(':');fj=rv.U/rv.jarname(row['ga'],f)
 if not rv.get(rv.jarurl(rv.MC,row['ga'],f),fj):res['method_verdict']='no_fixed_jar';return res
 res['fixed_version']=f
 rj=rv.J/rv.jarname(row['ga'],row['redhat_version']);uj=rv.U/rv.jarname(row['ga'],row['upstream_version'])
 fixcls=set()
 for ref in row['fix_refs'].split('|'):
  o,rp,kind,ident=ref.split('/');fixcls|=rv.patch_classes(o,rp,kind,ident) or set()
 with zipfile.ZipFile(rj) as z1,zipfile.ZipFile(uj) as z2,zipfile.ZipFile(fj) as z3:
  sets=[{n[:-6] for n in z.namelist() if n.endswith('.class')} for z in (z1,z2,z3)]
 tgt=sorted(x for x in sets[0]&sets[1] if x in fixcls or any(x.startswith(c+'$') for c in fixcls))
 R,Uu,F=methods(rj,tgt),methods(uj,tgt),methods(fj,[x for x in tgt if x in sets[2]])
 rh_changed=adopted=up_changed=0;ex=[]
 for c in tgt:
  for s in set(R[c])|set(Uu[c]):
   r,u,fv=R[c].get(s),Uu[c].get(s),F.get(c,{}).get(s)
   if fv!=u:up_changed+=1
   if r!=u:
    rh_changed+=1
    if r is not None and r==fv:adopted+=1;len(ex)<3 and ex.append(c.split('/')[-1]+'.'+s.split('(')[0].split()[-1])
 res.update(methods_changed_upstream=up_changed,methods_changed_redhat=rh_changed,methods_adopted=adopted,adopted_examples='|'.join(ex))
 res['method_verdict']='adopts_upstream_fix' if adopted else 'changes_fix_classes_differently' if rh_changed else 'no_method_change'
 return res
if __name__=='__main__':
 rows=[r for f in ['redhat_backport_verify.csv','redhat_backport_verify_random.csv'] for r in csv.DictReader(open(root/'pilot/results'/f)) if r['verdict'] in ('patched','unpatched')]
 for r in rows:r.setdefault('group','C_random')
 with ThreadPoolExecutor(6) as ex:out=list(ex.map(check,rows))
 with open(root/'pilot/results/redhat_method_check.csv','w') as fh:
  w=csv.DictWriter(fh,fieldnames=list(dict.fromkeys(k for r in out for k in r)));w.writeheader();w.writerows(out)
 for g in ['A_fixed','B_affected','C_random']:
  for v in ['patched','unpatched']:
   rs=[r for r in out if r['group']==g and r['verdict']==v]
   if rs:print(g,v,len(rs),collections.Counter(r['method_verdict'] for r in rs))

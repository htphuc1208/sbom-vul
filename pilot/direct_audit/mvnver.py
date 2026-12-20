"""Python port of Maven's ComparableVersion ordering (used by OSV/GHSA Maven ranges)."""
import functools
QUAL=["alpha","beta","milestone","rc","snapshot","","sp"];REL=str(QUAL.index(""))
ALIAS={"ga":"","final":"","release":"","cr":"rc"}
def _cq(q):return str(QUAL.index(q)) if q in QUAL else f"{len(QUAL)}-{q}"
class I:
 def __init__(s,v):s.v=int(v)
 def null(s):return s.v==0
 def cmp(s,o):
  if o is None:return 0 if s.v==0 else 1
  if isinstance(o,I):return (s.v>o.v)-(s.v<o.v)
  return 1
class S:
 def __init__(s,v,fd=False):
  if fd and len(v)==1:v={"a":"alpha","b":"beta","m":"milestone"}.get(v,v)
  s.v=ALIAS.get(v,v)
 def null(s):return _cq(s.v)==REL
 def cmp(s,o):
  if o is None:a,b=_cq(s.v),REL;return (a>b)-(a<b)
  if isinstance(o,I):return -1
  if isinstance(o,S):a,b=_cq(s.v),_cq(o.v);return (a>b)-(a<b)
  return -1
class L(list):
 def null(s):return len(s)==0
 def norm(s):
  for i in range(len(s)-1,-1,-1):
   x=s[i]
   if x.null():del s[i]
   elif not isinstance(x,L):break
 def cmp(s,o):
  if o is None:
   for x in s:
    r=x.cmp(None)
    if r:return r
   return 0
  if isinstance(o,I):return -1
  if isinstance(o,S):return 1
  for k in range(max(len(s),len(o))):
   a=s[k] if k<len(s) else None;b=o[k] if k<len(o) else None
   r=(-b.cmp(None) if a is None else a.cmp(b))
   if r:return r
  return 0
def parse(v):
 v=v.lower();root=L();cur=root;stack=[root];dig=False;st=0
 def item(d,b):return I(b) if d else S(b)
 for i,c in enumerate(v):
  if c in '.-':
   cur.append(I(0) if i==st else item(dig,v[st:i]));st=i+1
   if c=='-':n=L();cur.append(n);cur=n;stack.append(n)
  elif c.isdigit():
   if not dig and i>st:
    cur.append(S(v[st:i],True));st=i;n=L();cur.append(n);cur=n;stack.append(n)
   dig=True
  else:
   if dig and i>st:
    cur.append(item(True,v[st:i]));st=i;n=L();cur.append(n);cur=n;stack.append(n)
   dig=False
 if len(v)>st:cur.append(item(dig,v[st:]))
 while stack:stack.pop().norm()
 return root
def cmp(a,b):return parse(a).cmp(parse(b))
key=functools.cmp_to_key(cmp)
def affected(adv,ga,ver):
 """OSV semantics for one advisory: explicit versions or ECOSYSTEM ranges."""
 for a in adv.get('affected',[]):
  p=a.get('package',{})
  if p.get('ecosystem')!='Maven' or p.get('name')!=ga:continue
  if ver in (a.get('versions') or []):return True
  for r in a.get('ranges') or []:
   if r.get('type')!='ECOSYSTEM':continue
   intro=None
   for ev in r.get('events',[]):
    if 'introduced' in ev:intro=ev['introduced']
    elif 'fixed' in ev and intro is not None:
     if (intro=='0' or cmp(ver,intro)>=0) and cmp(ver,ev['fixed'])<0:return True
     intro=None
    elif 'last_affected' in ev and intro is not None:
     if (intro=='0' or cmp(ver,intro)>=0) and cmp(ver,ev['last_affected'])<=0:return True
     intro=None
   if intro is not None and (intro=='0' or cmp(ver,intro)>=0):return True
 return False
if __name__=='__main__':
 T=[("2.7.1.redhat-00015","2.7.3",-1),("2.7.1.redhat-00015","2.7.1",1),("2.7.1.redhat-00015","2.7.1.1",-1),("1.0","1",0),("1.0-alpha1","1.0",-1),("1.0-rc1","1.0-beta2",1),("1.0-sp1","1.0",1),
    ("4.1.94.Final-redhat-00003","4.1.100.Final",-1),("4.1.100.Final-redhat-00001","4.1.100.Final",1),("2.12.7.redhat-00001","2.12.7.1",-1),("1.33.0.SP1-redhat-00001","2.0",-1),("1.33.0.SP1-redhat-00001","1.33",1),
    ("1.2.3.Final","1.2.3",0),("1.0.0-SNAPSHOT","1.0.0",-1),("2.0.0.M1","2.0.0",-1),("9.4.58.v20250814","9.4.58",1)]
 bad=[(a,b,e,cmp(a,b)) for a,b,e in T if (cmp(a,b)>0)-(cmp(a,b)<0)!=e]
 print('fail' if bad else 'all ok',bad)

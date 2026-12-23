from common import *
from sbom_recovery.bytecode import parse_classfile
import tempfile
W=Path('/tmp/sbom_audit/fx/d1')
def h(src, *flags, name='T', m='f', tag='a'):
    c=compile_({name:src},W/tag,*flags); f=next(c.rglob(name.rsplit('/',1)[-1]+'.class'))
    ci=parse_classfile(f.read_bytes(),keep_graph=True) if 'keep_graph' in parse_classfile.__code__.co_varnames else parse_classfile(f.read_bytes())
    r=[x for (n,d),x in ci.methods.items() if n==m]
    return ci,r[0]
T=lambda body,pre='',mods='public',sig='void f(int x,int y,Object o,String s,int[] a)':f"public class T {{ {pre}\n static void X(){{}} static void Y(){{}} static void Z(){{}} static boolean chk(Object o){{return o!=null;}} static boolean chk2(Object o){{return o==null;}}\n {mods} {sig} {{ {body} }} }}"
# group B: a security-relevant change that MUST stay visible
B={
 'statement moved out of guard':('if(x>0){ if(y>0){ if(chk(o)) X(); Y(); } }','if(x>0){ if(y>0){ if(chk(o)) X(); } Y(); }'),
 'statement moved out of single guard, tail':('if(chk(o)){ X(); Y(); } Z();','if(chk(o)){ X(); } Y(); Z();'),
 'early return vs nothing (else target)':('if(!chk(o)) { X(); return; } Y();','if(!chk(o)) { X(); } Y();'),
 'break outer vs break inner':('L: for(int i=0;i<x;i++){ for(int j=0;j<y;j++){ if(chk(o)) break; X(); } Y(); }','L: for(int i=0;i<x;i++){ for(int j=0;j<y;j++){ if(chk(o)) break L; X(); } Y(); }'),
 'continue vs break':('for(int i=0;i<x;i++){ if(chk(o)) continue; X(); } Y();','for(int i=0;i<x;i++){ if(chk(o)) break; X(); } Y();'),
 'table switch: cases swapped':('switch(x){case 0: X(); break; case 1: Y(); break; case 2: Z(); break;}','switch(x){case 1: X(); break; case 0: Y(); break; case 2: Z(); break;}'),
 'table switch: case falls to deny/allow':('switch(x){case 0: case 1: X(); break; case 2: Y(); break;}','switch(x){case 0: X(); break; case 1: case 2: Y(); break;}'),
 'lookup switch: deny group changed':('switch(x){case 1: case 100: X(); break; case 1000: Y(); break;}','switch(x){case 1: X(); break; case 100: case 1000: Y(); break;}'),
 'int constant/threshold':('if(x>1000) X();','if(x>1024) X();'),
 'small constant':('if(x>1) X();','if(x>2) X();'),
 'comparison off by one':('if(x>y) X();','if(x>=y) X();'),
 'condition negated':('if(chk(o)) X(); else Y();','if(!chk(o)) X(); else Y();'),
 'string constant':('if("a".equals(s)) X();','if("b".equals(s)) X();'),
 'call target name':('if(chk(o)) X();','if(chk2(o)) X();'),
 'exception type thrown':('if(x>0) throw new IllegalStateException();','if(x>0) throw new IllegalArgumentException();'),
 'caught type':('try{X();}catch(IllegalStateException e){Y();}','try{X();}catch(RuntimeException e){Y();}'),
 'try range widened':('Y(); try{X();}catch(IllegalStateException e){Z();}','try{Y();X();}catch(IllegalStateException e){Z();}'),
 'null check added':('X();','if(o==null) return; X();'),
 'args swapped':('System.arraycopy(a,x,a,y,1);','System.arraycopy(a,y,a,x,1);'),
 'int -> long arithmetic':('if(x+y>a.length) X();','if((long)x+y>a.length) X();'),
 '&& -> ||':('if(x>0 && y>0) X();','if(x>0 || y>0) X();'),
}
rows=[]
for k,(v,f) in B.items():
    _,a=h(T(v),tag='v'); _,b=h(T(f),tag='f')
    rows.append((k,a.raw_hash!=b.raw_hash,a.norm_hash!=b.norm_hash,(a.triplets!=b.triplets) if hasattr(a,'triplets') else None))
# changes outside the body
for k,(p1,m1),(p2,m2) in (('synchronized added',('','public'),('','public synchronized')),('public -> private',('','public'),('','private')),('static final field constant',('static final int LIM=10;','public'),('static final int LIM=20;','public')),('@Deprecated-like annotation (runtime)',('','public'),('','@Deprecated public'))):
    ca,a=h(T('if(x>5) X();',p1,m1),tag='v'); cb,b=h(T('if(x>5) X();',p2,m2),tag='f')
    rows.append((k,a.raw_hash!=b.raw_hash,a.norm_hash!=b.norm_hash,f'class hash differs={ca.norm_class_hash!=cb.norm_class_hash}'))
print('B. security-relevant changes: must be DISTINGUISHABLE'); print(f"{'change':44}{'raw':>6}{'norm':>6}  triplet")
for r in rows: print(f"{r[0]:44}{str(r[1]):>6}{str(r[2]):>6}  {r[3]}", '   <== COLLISION' if r[1] and not r[2] else ('   <== invisible even raw' if not r[1] else ''))
# group A: same source, must be EQUAL
A={
 'debug info -g / -g:none':('int k=0; for(int i=0;i<x;i++){k+=i; X();} if(k>y) Y();',('-g','--release','8'),('-g:none','--release','8')),
 'release 8 vs 17 (loops, ifs)':('int k=0; for(int i=0;i<x;i++){k+=i; X();} if(k>y) Y();',('--release','8'),('--release','17')),
 'string concat 8 vs 17':('if((s+x+":"+y).length()>3) X();',('--release','8'),('--release','17')),
 'lambda 8 vs 17':('Runnable r=()->X(); r.run();',('--release','8'),('--release','17')),
 'string switch 8 vs 17':('switch(s){case "a":X();break;case "bb":Y();break;}',('--release','8'),('--release','17')),
 'try-with-resources 8 vs 17':('try(java.io.StringReader r=new java.io.StringReader(s)){X();}catch(Exception e){Y();}',('--release','8'),('--release','17')),
 'null-check requireNonNull 8 vs 17':('T t=new T(); class I{} t.new J();',('--release','8'),('--release','17')),
}
print('\nA. same source, different build: must be EQUAL')
for k,(s,f1,f2) in A.items():
    pre='class J{}' if 'new J' in s else ''
    _,a=h(T(s,pre),*f1,tag='v'); _,b=h(T(s,pre),*f2,tag='f')
    print(f"{k:44}raw equal={a.raw_hash==b.raw_hash!s:6} norm equal={a.norm_hash==b.norm_hash}")
_,a=h(T('int k=x; if(k>y) X();'),tag='v'); _,b=h(T('int zz=x; if(zz>y) X();'),tag='f'); print('local renamed'.ljust(44),'norm equal=',a.norm_hash==b.norm_hash)

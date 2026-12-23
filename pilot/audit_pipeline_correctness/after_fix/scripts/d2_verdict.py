"""Verdict rules on compiled fixtures. Library `lib` has 2 changed classes, 3 changed methods + 1 hook."""
import sys; CLEAR=len(sys.argv)>1
from common import *
from sbom_recovery.method_evidence import *
import json, io
W=Path('/tmp/sbom_fix_data/fx/d2'); out=[]
G=lambda parse,resolve,extra='':f'''package lib; public class Guard {{ java.util.List<String> l=new java.util.ArrayList<>(); int n;
 static boolean bad(String s){{ return s.contains(".."); }}
 public String parse(String s){{ {parse} }}
 public String resolve(String s,int d){{ {resolve} }}
 public int size(){{ return l.size()+n; }} {extra} }}'''
V_p='StringBuilder b=new StringBuilder(); for(char c:s.toCharArray()){ b.append(c); } l.add(b.toString()); return b.toString();'
F_p='if(bad(s)) throw new IllegalArgumentException("traversal"); '+V_p
V_r='String r=s; while(r.startsWith("$")){ r=resolve(r.substring(1),d); n++; } return r;'
F_r='if(d>1000) throw new IllegalStateException("depth"); String r=s; while(r.startsWith("$")){ r=resolve(r.substring(1),d+1); n++; } return r;'
H=lambda b:f'package lib; public class Helper {{ static int cap(int n){{ {b} }} static int two(int n){{ return n*2; }} }}'
V_h='return n;'; F_h='return Math.min(n,4096);'
def J(name,p,r,h=None,extra='',flags=('-g','--release','8'),only=None,rename=None,tail=None):
    src={'lib/Guard':G(p,r,extra)}
    src['lib/Helper']=H(h or V_h)
    c=compile_(src,W/name,*flags); return jar(c,W/f'{name}.jar',only=only,extra=tail),c
vj,vc=J('vuln',V_p,V_r,V_h); fj,fc=J('fixed',F_p,F_r,F_h)
tm=[dict(**{'class':'lib/Guard'},method='parse',kind='changed'),dict(**{'class':'lib/Guard'},method='resolve',kind='changed'),dict(**{'class':'lib/Helper'},method='cap',kind='changed')]
form=build_signature_form('CVE-2099-0001','GHSA-x','org.ex:lib',tm,[vj],[fj],vuln_versions=['1.0'])
P=BytecodeMethodEvidenceProvider({form.ga:[form]})
def run(name,j,truth,fm=form,**k):
    e=P.evaluate_form(j,fm,allow_class_absence_clear=CLEAR,version_confirmed=CLEAR,installed_versions=k.pop('iv',['1.0']),**k)
    flag=''
    if e.state in('not_affected','resolved_with_pedigree') and truth=='vulnerable': flag='<== FALSE-SAFE'
    if e.state=='affected' and truth=='safe': flag='<== FALSE ALARM'
    out.append((name,truth,e.state,e.rule,e.confidence,flag)); print(f'{name:60}{truth:11}{e.state:24}{e.rule:34}{e.confidence:<6}{flag}\n     {e.detail[:150]}')
    return e
print('keys',list(form.norm_forms), 'diff',list(form.diff_forms))
run('all vulnerable',vj,'vulnerable'); run('all fixed',fj,'safe')
MOD_r='String r=s; int k=0; while(r.startsWith("$")){ k++; r=resolve(r.substring(1),d); n+=k; l.add(r); } return r.trim();'   # still no depth limit
run('partial patch: parse fixed, resolve still vulnerable',J('p1',F_p,V_r,F_h)[0],'vulnerable')
e=run('partial patch: parse fixed, resolve vulnerable but LOCALLY MODIFIED',J('p2',F_p,MOD_r,F_h)[0],'vulnerable'); print('     trace',json.dumps([{k:v for k,v in t.items() if k in('method','result','match','key','decision','outcome','counts','score')} for t in e.method_trace])[:700])
run('partial patch: only 1-line Helper.cap fixed, Guard modified',J('p3',V_p.replace('b.append(c)','b.append(c);n++'),MOD_r,F_h)[0],'vulnerable')
run('neither: both modified',J('p4',V_p.replace('b.append(c)','b.append(c);n++'),MOD_r,'return n+0+n;')[0],'vulnerable')
run('resolve renamed (method missing), parse fixed',jar(compile_({'lib/Guard':G(F_p,MOD_r).replace('resolve(','resolveX('),'lib/Helper':H(F_h)},W/'p5'),W/'p5.jar'),'vulnerable')
run('only Helper kept & fixed (Guard stripped)',J('p6',V_p,V_r,F_h,only=lambda n:'Helper' in n)[0],'safe')
# two copies
a=J('c1',F_p,F_r,F_h)[1]
def two(name,c1,c2,p='shadow/'):
    ex={p+str(f.relative_to(c2)):f.read_bytes() for f in c2.rglob('*.class')}; return jar(c1,W/f'{name}.jar',extra=ex)
run('two copies: fixed + vulnerable',two('m1',fc,vc),'vulnerable')
run('two copies: fixed + modified-vulnerable (parse fixed there)',two('m2',fc,J('m2x',F_p,MOD_r,F_h)[1]),'vulnerable')
run('two copies: fixed + all-modified vulnerable',two('m3',fc,J('m3x',V_p.replace('b.append(c)','b.append(c);n++'),MOD_r,'return n+0+n;')[1]),'vulnerable')
json.dump(out,open('/tmp/sbom_fix_data/d2_out.json','w'))

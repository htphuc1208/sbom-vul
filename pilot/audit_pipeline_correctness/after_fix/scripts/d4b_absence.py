"""Rule R4 (class absence) with unreadable inputs and unknown versions."""
import sys; CLEAR=len(sys.argv)>1
from common import *
from sbom_recovery.method_evidence import *
from sbom_recovery.bytecode import analyze_jar
import io
W=Path('/tmp/sbom_fix_data/fx/d4b')
src=lambda k:{f'org/example/library/{n}':f'package org.example.library; public class {n} {{ int value; public int run(int a){{ int s=0; for(int i=0;i<a;i++) s+=i*{i+2}; return s; }} }}' for i,n in enumerate(['Alpha','Beta','Gamma','Delta','Order','Client','Server','Reader','Writer','Config']+['Handler%s'%w for w in ('Input','Output','Session','Request','Response','Header','Cookie','Filter','Router','Buffer','Stream','Encoder','Decoder','Socket','Channel','Timer','Logger','Cache','Store','Index')])}|{'org/example/library/Parser':f'package org.example.library; public class Parser {{ public int parse(int n){{ {k} return n*7; }} }}'}
vc=compile_(src(''),W/'v'); fc=compile_(src('if(n>99) throw new IllegalArgumentException("big");'),W/'f')
vj=jar(vc,W/'v.jar'); fj=jar(fc,W/'f.jar')
form=build_signature_form('CVE-2099-0002','G','org.ex:lib',[{'class':'org/example/library/Parser','method':'parse','kind':'changed'}],[vj],[fj],vuln_versions=['1.0'])
P=BytecodeMethodEvidenceProvider({form.ga:[form]})
def run(name,j,truth,iv=['1.0']):
    e=P.evaluate_form(j,form,allow_class_absence_clear=CLEAR,version_confirmed=CLEAR,installed_versions=iv)
    a=analyze_jar(j)
    fs='<== FALSE-SAFE' if truth=='vulnerable' and e.state in('not_affected','resolved_with_pedigree') else ''
    print(f"{name:66}{truth:11}{e.state:14}{e.rule:30}{e.confidence:<5}{fs}  | analyze: classes={len(a.class_hashes) if hasattr(a,'class_hashes') else '?'} {dict((k,getattr(a,k)) for k in ('truncated','nested_truncated','warnings','parse_errors','errors') if hasattr(a,k))}")
P0=(vc/'org/example/library/Parser.class').read_bytes(); nop=lambda n:'Parser' not in n
run('vulnerable class present',vj,'vulnerable')
run('class truly removed',jar(vc,W/'a.jar',only=nop),'safe')
run('vulnerable class present, classfile major version bumped to 99',jar(vc,W/'b0.jar',only=nop,extra={'org/example/library/Parser.class':P0[:6]+(99).to_bytes(2,'big')+P0[8:]}),'vulnerable')
run('vulnerable class present but unparseable (unknown CP tag)',jar(vc,W/'b.jar',only=nop,extra={'org/example/library/Parser.class':P0[:10]+b'\x63'+P0[11:]}),'vulnerable')
inner=(W/'v.jar').read_bytes()
def nest(b,n): 
    s=io.BytesIO(); z=zipfile.ZipFile(s,'w'); z.writestr(n,b); z.close(); return s.getvalue()
def outer(name,extra): return jar(vc,W/name,only=nop,extra=extra)
run('vulnerable copy in nested JAR, 1 level (BOOT-INF/lib)',outer('n1.jar',{'BOOT-INF/lib/lib-1.0.jar':inner}),'vulnerable')
run('vulnerable copy in nested JAR, 2 levels',outer('n2.jar',{'BOOT-INF/lib/w.jar':nest(inner,'org/example/library/lib-1.0.jar')}),'vulnerable')
run('vulnerable copy in nested .war/.zip',outer('n3.jar',{'app/inner.war':nest(inner,'WEB-INF/lib/lib-1.0.jar')}),'vulnerable')
run('vulnerable copy as nested .jarjar / renamed .bin',outer('n4.jar',{'embedded/lib.bin':inner}),'vulnerable')
run('nested JAR corrupt (truncated bytes)',outer('n5.jar',{'BOOT-INF/lib/lib-1.0.jar':inner[:len(inner)//2]}),'vulnerable')
# entry whose CRC is wrong -> read error
p=W/'crc.jar'; shutil.copy(vj,p); b=bytearray(p.read_bytes()); z=zipfile.ZipFile(p); i=z.getinfo('org/example/library/Parser.class'); off=i.header_offset+30+len(i.filename); b[off+40]^=0xff; p.write_bytes(b)
run('entry with bad CRC (read error)',p,'vulnerable')
# real relocated + class renamed
ren={'org/example/library/Parser':src('')['org/example/library/Parser'].replace('class Parser','class PayloadReader')}; s=src(''); s.pop('org/example/library/Parser'); s['org/example/library/PayloadReader']=ren['org/example/library/Parser']
run('fork renamed the vulnerable class (Parser->PayloadReader)',jar(compile_(s,W/'r'),W/'r.jar'),'vulnerable')
s2=src(''); s2.pop('org/example/library/Parser'); s2['org/example/library/Client']=s2['org/example/library/Client'].replace('int v;','int value; public int parse(int n){ return n*7; }')
run('older release: flaw lived in Client, version UNKNOWN',jar(compile_(s2,W/'o'),W/'o.jar'),'vulnerable',iv=[])
run('older release: flaw lived in Client, version known 0.9',W/'o.jar','vulnerable',iv=['0.9'])
run('unrelated wrapper keeping only 1 class of lib, version unknown',jar(vc,W/'u.jar',only=lambda n:'Alpha' in n),'safe',iv=[])

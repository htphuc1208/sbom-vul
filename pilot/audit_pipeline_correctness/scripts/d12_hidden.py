from common import *
import json,re,collections
from sbom_recovery.ondemand import OSVCatalog,advisory_affects_version
R='/home/phucht/project/recovery_sbom2/pilot/results/after_fix/fix2/'; C=OSVCatalog(Path('/tmp/sbom_audit/osv/all.zip'),online=False)
S4=json.load(open(R+'s4_verdicts.json'))['rows']; S3=json.load(open(R+'s3_verdicts.json'))['rows']
x=next(r for r in S4 if 'cassandra-driver-core' in r['path'] and r['cve']=='CVE-2025-25193' and r['kind']=='hidden'); z=zipfile.ZipFile(x['jar'])
print('cassandra jar netty modules:',sorted({re.search(r'version=(\S+)',z.read(n).decode())[1]+' '+n.split('/')[-2] for n in z.namelist() if n.endswith('pom.properties') and 'netty' in n})); print('  relocated netty pkgs',sorted({n.rsplit('/',1)[0] for n in z.namelist() if n.endswith('PlatformDependent.class')}),'| verdict',x['state'],x['detail'],'| obf',x['obf'])
a=C.get_advisory('CVE-2025-25193'); print('  advisory affects 4.1.94.Final:',advisory_affects_version(a,'io.netty:netty-common','4.1.94.Final'),'explicitly listed:',any('4.1.94.Final' in (e.get('versions') or []) for e in a['affected'])); print('  ',a.get('summary'))
z=zipfile.ZipFile(next(r for r in S3 if 'ldapbrowser' in r['gav'])['jar']); print('ldapbrowser packages',collections.Counter('/'.join(n.split('/')[:4]) for n in z.namelist() if n.endswith('.class')).most_common(6))
def ver(r):
    z=zipfile.ZipFile(r['jar']); g,a=r['ga'].split(':'); own=set()
    for n in z.namelist():
        if n.endswith('pom.properties'):
            t=dict(re.findall(r'^(groupId|artifactId|version)\s*=\s*(\S+)',z.read(n).decode('utf8','replace'),re.M))
            if t.get('groupId')==g and t.get('artifactId')==a: own.add(t.get('version'))
            if a.split('-')[0]==str(t.get('artifactId')).split('-')[0]: own.add('~'+t['artifactId']+':'+str(t.get('version')))
    f=r.get('path') or r.get('gav') or ''; return sorted(own)[:3],f
for nm,S in(('docker hidden',[r for r in S4 if r['kind']=='hidden']),('uber',S3)):
    A=[r for r in S if r['state']=='affected' and r['missed_by_all'] in(True,'True')]; print(f'\n## {nm}: affected & missed by all: {len(A)}; distinct (jar,ga)',len({(r['jar'],r['ga']) for r in A}),'distinct GA',len({r['ga'] for r in A}))
    for (g,j),n in collections.Counter((r['ga'],r['jar']) for r in A).most_common(40):
        r=next(q for q in A if q['ga']==g and q['jar']==j); o,f=ver(r); print(f"  {n}x {g:46} est={r['cands'][:3]} | {f[-62:]} | meta {o} | {r['detail'][:58]}")

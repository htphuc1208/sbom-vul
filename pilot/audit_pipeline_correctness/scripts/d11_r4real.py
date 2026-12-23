"""Every R4 clearance in the project's own latest Docker/uber-JAR results: is the identity/version it relied on right, and is the true version affected?"""
from common import *
import json,re,io
from sbom_recovery.ondemand import OSVCatalog,advisory_affects_version
R='/home/phucht/project/recovery_sbom2/pilot/results/after_fix/fix2/'
C=OSVCatalog(Path('/tmp/sbom_audit/osv/all.zip'),online=False)
def meta(z,pre=''):
    out=[]
    for n in z.namelist():
        if n.endswith('pom.properties'):
            t=z.read(n).decode('utf8','replace'); g=dict(re.findall(r'^(groupId|artifactId|version)\s*=\s*(\S+)',t,re.M)); out.append(f"{g.get('groupId')}:{g.get('artifactId')}:{g.get('version')}")
        if n.endswith('io.netty.versions.properties'): out+= ['netty:'+x for x in re.findall(r'^(netty-common\.version=\S+)',z.read(n).decode('utf8','replace'),re.M)]
        if n.lower().endswith('.jar') and not pre:
            try: out+= [f'[{n.rsplit("/",1)[-1]}]']
            except Exception: pass
    try:
        m=z.read('META-INF/MANIFEST.MF').decode('utf8','replace'); out+=['MF:'+x.strip() for x in re.findall(r'^(?:Implementation-Version|Bundle-Version|Specification-Version|Implementation-Title): .*',m,re.M)][:3]
    except KeyError: pass
    return out
for f in('s4_verdicts.json','s3_verdicts.json'):
    for x in json.load(open(R+f))['rows']:
        if x['state']!='not_affected' or not x['detail'].startswith('fix class(es) absent from verified'): continue
        if f[1]=='4' and x['kind']!='hidden': continue
        z=zipfile.ZipFile(x['jar']); m=meta(z); fam=x['ga'].split(':')[1].split('-')[0].split('.')[-1]
        rel=[a for a in m if fam in a or a.startswith(('MF','netty'))][:5]
        a=C.get_advisory(x['cve']); rng=[[tuple(e.items())[0] for e in r['events']] for af in a['affected'] if af['package']['name']==x['ga'] for r in af.get('ranges',[])]
        print(f"{x.get('path',x.get('gav',''))[-55:]:56}{x['ga'].split(':')[1][:34]:35}{x['cve']} est={x['cands'][:3]} | inside: {rel} | OSV {rng[:4]}")

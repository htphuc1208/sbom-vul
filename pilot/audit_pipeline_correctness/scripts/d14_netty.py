from common import *
import json,glob
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.matcher import SQLiteReferenceIndex
from sbom_recovery.ondemand import OSVCatalog,advisory_affects_version
from studio import domain
R='/home/phucht/project/recovery_sbom2/'; L=set(json.load(open(R+'pilot/results/exploit_labels_lock.json'))['test_cves'])
C=OSVCatalog(Path('/tmp/sbom_audit/osv/all.zip'),online=False); I=SQLiteReferenceIndex(Path('/tmp/sbom_audit/sc/norm_watchlist_prod.db'))
cid=lambda a: next((x for x in a.get('aliases') or [] if x.startswith('CVE-')),a['id'])
S4=json.load(open(R+'pilot/results/after_fix/fix2/s4_verdicts.json'))['rows']
jars={'cassandra':(next(r['jar'] for r in S4 if 'cassandra-driver-core' in r['path']),'4.1.94.Final')}
f=[r['jar'] for r in S4 if 'flink' in r['image'] and 'netty' in r['ga']]; 
if f: jars['flink']=(f[0],'4.1.100.Final')
print({k:v[0][-60:] for k,v in jars.items()})
for k,(j,true) in jars.items():
    p=analyze_jar(Path(j)); tot=[0,0,0]
    for c in I.match_origin_aware(p.informative_hashes,query_hash_to_names=p.hash_to_names):
        if not c.ga.startswith('io.netty'): continue
        A=[a for a in C.get_advisories_for_ga(c.ga) if cid(a) not in L]; o={cid(a) for a in A if advisory_affects_version(a,c.ga,true)}; m={cid(a) for a in A if any(advisory_affects_version(a,c.ga,v) for v in c.candidate_versions)}
        tot[0]+=len(o); tot[1]+=len(o&m); tot[2]+=len(m-o)
        print(f'  {k:10}{c.ga:36} est {c.candidate_versions[:3]} conf {c.confidence_score} certain {c.certain_in_db} | real CVEs {len(o)} found {len(o&m)} missed {len(o-m)} wrong extra {len(m-o)} | DB has',sorted(r['version'] for r in I.refs.values() if r['ga']==c.ga))
    print('  total real',tot[0],'found',tot[1],'extra',tot[2])
for s in('S1','S2','S3'):
    d=Path(f'/tmp/sbom_audit/fx/d5/{s}/out'); 
    for n in('bom.cdx.json','bom.vex.cdx.json'): print(s,n,'schema errors:',len(domain.validate_document(json.load(open(d/n)))))

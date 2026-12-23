from common import *
import json,collections
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.matcher import SQLiteReferenceIndex
R='/home/phucht/project/recovery_sbom2/pilot/results/'; L=set(json.load(open(R+'exploit_labels_lock.json'))['test_cves'])
S4=json.load(open(R+'after_fix/fix2/s4_verdicts.json'))['rows']; S3=json.load(open(R+'after_fix/fix2/s3_verdicts.json'))['rows']
print('locked CVEs among docker/uber rows',len({r['cve'] for r in S4+S3}&L)); print('named in report, locked?',[c for c in ['CVE-2025-25193','CVE-2026-33557','CVE-2024-7254','CVE-2018-19360','CVE-2019-14540','CVE-2019-20330','CVE-2018-11039','CVE-2022-42889','CVE-2013-7285','CVE-2016-6798','CVE-2024-7708','CVE-2026-102554'] if c in L])
A=[r for r in S3 if r['state']=='affected' and r['missed_by_all']]; k=collections.defaultdict(set)
for r in A: k[(r['jar'],r['cve'])].add(r['ga'].split(':')[1])
print('uber: distinct (jar,CVE)',len(k),'of',len(A),'| duplicated under two library names:',[(j.rsplit('/',1)[-1],c,sorted(g)) for (j,c),g in k.items() if len(g)>1])
B=[r for r in S4 if r['kind']=='hidden' and r['state']=='affected' and r['missed_by_all']]; print('docker: distinct (jar,CVE)',len({(r['jar'],r['cve']) for r in B}),'of',len(B))
I=SQLiteReferenceIndex(Path('/tmp/sbom_audit/sc/norm_watchlist_prod.db'))
for key,ga in (('ldapbrowser','xerces:xercesImpl'),('ratis-thirdparty','io.netty:netty-all')):
    j=next(r['jar'] for r in S3 if key in r['jar'] or key in r['gav']); p=analyze_jar(Path(j)); m=[c for c in I.match_origin_aware(p.informative_hashes,query_hash_to_names=p.hash_to_names)]
    for c in m:
        if c.ga==ga or key=='ldapbrowser': print(key,c.ga,c.candidate_versions[:4],'matched',c.matched_classes,'/',c.reference_classes,'contain',round(c.containment,3),'conf',c.confidence_score,'as',(c.class_names or [])[:5] if hasattr(c,'class_names') else '')
rows=[r for r in S3+S4 if r['state']=='affected' and r['cve'] and '(1 vulnerable, 6 fixed)' in r['detail']]; print([(r['cve'],r['detail'],r['cands']) for r in rows][:3])
hid=[r for r in S4 if r['kind']=='hidden']; print('hidden rows',len(hid),'status of review rows',collections.Counter(r['status'] if r['status']!='cached' else 'signature but unclear' for r in hid if r['state']=='in_triage'))
al=[r for r in S4 if r['kind']=='alert']; print('alert review status',collections.Counter(r['status'] if r['status']!='cached' else 'signature but unclear' for r in al if r['state']=='in_triage'))

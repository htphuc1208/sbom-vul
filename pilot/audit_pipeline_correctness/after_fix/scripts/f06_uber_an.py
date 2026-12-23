import json,glob,collections,os
B='/tmp/sbom_fix_data/f06/uber'
print(f"{'uber-JAR':52} {'hidden':>6} | before: CVEs aff clr rev | after: CVEs aff clr rev | unlikely | not checked")
tot=collections.Counter(); newaff=[]
for j in sorted(os.listdir(B)):
    try: b,a=[json.load(open(f'{B}/{j}/{m}/out/image-audit-report.json')) for m in('before','after')]
    except FileNotFoundError: continue
    def c(r): p=r['cve_proof_counts']; return [len(r['verified_cves']),p['affected'],p['resolved_with_pedigree']+p['not_affected'],p['in_triage']]
    x,y=c(b),c(a); print(f"{j:52} {a['hidden_in_archive_count']:6} | {x[0]:12} {x[1]:3} {x[2]:3} {x[3]:3} | {y[0]:11} {y[1]:3} {y[2]:3} {y[3]:3} | {len(a['unlikely_cves']):8} | {a['cves_not_checked']}")
    k=lambda v:(v['ga'],v['cve']); old={k(v):v['state'] for v in b['verified_cves']}; new={k(v):v for v in a['verified_cves']}
    lost=set(old)-set(new); ch=[(q,old[q],new[q]['state'],new[q]['detail'][:120]) for q in old if q in new and old[q]!=new[q]['state']]
    if lost or ch: print('     no longer listed:',lost,'changed:',ch)
    newaff+=[(j.split('__')[1],v['ga'].split(':')[1],v['candidate_versions'],v['cve'],v['found_by'],v['evidence_tier']) for q,v in new.items() if v['state']=='affected' and old.get(q)!='affected']
print('newly affected:'); [print('  ',*n) for n in newaff]

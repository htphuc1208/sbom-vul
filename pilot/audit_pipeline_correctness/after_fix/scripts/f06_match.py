"""F-06, step 1: recognise release JARs whose exact version is missing from the reference DB.
usage: f06_match.py dev|new shard n     (dev = the 164 JARs of the audit; new = libraries the audit did not use)"""
import collections, json, random, sys, time
from pathlib import Path
sys.path.insert(0, '/tmp/sbom_fix')
from sbom_recovery.bytecode import analyze_jar
from sbom_recovery.matcher import SQLiteReferenceIndex
split, sh, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
J = json.load(open('/tmp/sbom_audit/jars.json'))
I = SQLiteReferenceIndex(Path('/tmp/sbom_audit/sc/norm_watchlist_prod.db'))
dev = sorted({(r['ga'], r['v']) for r in json.load(open('/tmp/sbom_audit/d6m_all.json'))['rows']})
if split == 'dev':
    jobs = dev
else:
    seen, rnd, jobs = {g for g, _ in dev}, random.Random(20261224), []
    for ga in sorted(J):
        if ga in I.versions_by_ga and ga not in seen:
            vs = sorted(set(J[ga]) - I.versions_by_ga[ga]); rnd.shuffle(vs)
            jobs += [(ga, v) for v in vs[:2]]
print(split, 'JARs', len(jobs), 'libraries', len({g for g, _ in jobs}))
out, t0 = [], time.time()
for ga, v in jobs[sh::n]:
    try:
        p = analyze_jar(Path(J[ga][v]), inspect_nested=True)
        rec = I.match_origin_aware(p.informative_hashes, query_hash_to_names=p.hash_to_names) if p.informative_hashes else []
    except Exception as e:
        out.append(dict(ga=ga, v=v, err=repr(e)[:200])); continue
    m = next((c for c in rec if c.ga == ga), None)
    out.append(dict(ga=ga, v=v, jar=J[ga][v], found=bool(m), cand=m.candidate_versions if m else [], bounds=m.version_bounds if m else None,
                    cont=m.containment if m else 0, others=[c.ga for c in rec if c.ga != ga], inf=len(p.informative_hashes)))
json.dump(out, open(f'/tmp/sbom_fix_data/f06/match_{split}_{sh}.json', 'w')); print(sh, len(out), round(time.time()-t0), 's')

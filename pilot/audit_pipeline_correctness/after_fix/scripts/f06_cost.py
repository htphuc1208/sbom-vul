"""Cost of one check with an empty cache (random CVEs from the lookups, test CVEs excluded). usage: f06_cost.py shard"""
import json, random, sys, tempfile, time; from pathlib import Path
sys.path.insert(0, '/tmp/sbom_fix'); from sbom_recovery.ondemand import OnDemandMethodVerifier
rows = [(r, c) for s in ('dev', 'new') for r in json.load(open(f'/tmp/sbom_fix_data/f06/lookup_{s}_on.json')) if r['found'] for c in r['all']]
rnd = random.Random(7); rnd.shuffle(rows); sh = int(sys.argv[1]); t0 = time.time(); T = []
V = OnDemandMethodVerifier(cache_dir=Path(tempfile.mkdtemp(prefix='f06cost', dir='/tmp/sbom_fix_data/f06')), osv_zip=Path('/tmp/sbom_audit/osv/all.zip'), online=True)
for r, c in rows[sh::2]:
    if time.time() - t0 > 75: break
    t = time.time(); ev, res = V.verify_finding(Path(r['jar']), r['ga'], c, installed_version=r['cand'][0], candidate_versions=r['cand']); T.append((round(time.time()-t, 1), res.status))
json.dump(T, open(f'/tmp/sbom_fix_data/f06/cost_{sh}.json', 'w')); print(sh, 'checks', len(T), 'mean', round(sum(t for t, _ in T)/len(T), 1), 's', sorted(T)[-4:])

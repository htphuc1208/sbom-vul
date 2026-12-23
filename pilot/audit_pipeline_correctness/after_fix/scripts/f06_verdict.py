"""F-06, step 3: bytecode verdicts for every CVE of the recognised library that has a signature. usage: f06_verdict.py shard n"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, '/tmp/sbom_fix')
from sbom_recovery.ondemand import OnDemandMethodVerifier, advisory_affects_version
sh, n = int(sys.argv[1]), int(sys.argv[2])
L = set(json.load(open('/home/phucht/project/recovery_sbom2/pilot/results/exploit_labels_lock.json'))['test_cves'])
V = OnDemandMethodVerifier(cache_dir=Path('/tmp/sbom_fix_data/f06/verify'), osv_zip=Path('/tmp/sbom_audit/osv/all.zip'), online=False)
import sqlite3
have = {}
for ga, cve in sqlite3.connect('/tmp/sbom_fix_data/f06/verify/forms_cache.db').execute('select ga,cve from resolved_forms'): have.setdefault(ga, []).append(cve)
rows = [dict(r, split=s) for s in ('dev', 'new') for r in json.load(open(f'/tmp/sbom_fix_data/f06/lookup_{s}_on.json')) if r['found'] and r['ga'] in have]
NEW = 'plain' not in sys.argv
out, err, t0, skipped = [], [], time.time(), 0
for r in rows[sh::n]:
    hits, likely = V.advisories_to_check(r['ga'], r['cand'], tuple(r['bounds'])); tiers = {h[0]: h[2] for h in hits}
    for cve in sorted(have[r['ga']]):
        assert cve not in L
        adv = V.catalog.get_advisory(cve)
        if not adv or adv.get('withdrawn'): continue
        real = advisory_affects_version(adv, r['ga'], r['v'])
        name = next((x for x in adv.get('aliases') or [] if x.startswith('CVE-')), adv['id'])
        if name not in tiers: skipped += 1; continue      # the advisory names only a parent library
        tier = tiers[name]
        try:
            ev, res = V.verify_finding(Path(r['jar']), r['ga'], cve, installed_version=r['cand'][0], candidate_versions=r['cand'], declared_affected=True, **(dict(likely_versions=likely, found_by=tier) if NEW else {}))
        except Exception as e: err.append((r['ga'], r['v'], cve, repr(e)[:200])); continue
        out.append(dict(split=r['split'], ga=r['ga'], v=r['v'], cand=r['cand'], bounds=r['bounds'], cve=name, real=real, tier=tier, state=ev.state, rule=ev.rule, etier=ev.evidence_tier, conf=ev.confidence, votes=[ev.vuln_votes, ev.fixed_votes], detail=ev.detail[:200]))
json.dump(dict(rows=out, err=err), open(f'/tmp/sbom_fix_data/f06/verdict_{sh}.json', 'w')); print(sh, 'JARs', len(rows[sh::n]), 'verdicts', len(out), 'errors', len(err), 'advisory lists another library', skipped, round(time.time()-t0), 's')

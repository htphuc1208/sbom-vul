"""Collect the signatures that already exist (newest resolver first) into one private DB. Test CVEs are left out."""
import glob, json, sqlite3, collections
from pathlib import Path
L = set(json.load(open('/home/phucht/project/recovery_sbom2/pilot/results/exploit_labels_lock.json'))['test_cves'])
out = Path('/tmp/sbom_fix_data/f06/verify/forms_cache.db'); out.parent.mkdir(exist_ok=True); out.unlink(missing_ok=True)
c = sqlite3.connect(out); c.execute('CREATE TABLE resolved_forms (ga TEXT NOT NULL, cve TEXT NOT NULL, osv_id TEXT, status TEXT NOT NULL, detail TEXT, meta_json TEXT, form_json TEXT, PRIMARY KEY (ga, cve))')
best = {}
for f in ['/tmp/sbom_fix_data/dev/forms_cache.db', *sorted(glob.glob('/tmp/sbom_audit/db/*forms_cache.db'))]:
    if 'redhat' in f: continue
    for row in sqlite3.connect(f'file:{f}?mode=ro', uri=True).execute('select * from resolved_forms'):
        if row[1] in L or not row[6]: continue
        ver = json.loads(row[5] or '{}').get('resolver_version', 0)
        if (row[0], row[1]) not in best or ver > best[row[0], row[1]][0]: best[row[0], row[1]] = (ver, row)
c.executemany('insert into resolved_forms values (?,?,?,?,?,?,?)', [r for _, r in best.values()]); c.commit()
rows = [r for s in ('dev', 'new') for r in json.load(open(f'/tmp/sbom_fix_data/f06/lookup_{s}_on.json')) if r['found']]
G = {r['ga'] for r in rows}
print('signatures', len(best), collections.Counter(v for v, _ in best.values()), 'for sampled libraries', sum(k[0] in G for k in best), 'libraries', len({k[0] for k in best if k[0] in G}))
print('JAR-signature pairs', sum(sum(k[0] == r['ga'] for k in best) for r in rows))

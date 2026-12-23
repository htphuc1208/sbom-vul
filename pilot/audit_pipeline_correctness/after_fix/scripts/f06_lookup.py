"""F-06, step 2: which CVEs are looked up for the recognised JARs. usage: f06_lookup.py dev|new [online|offline]"""
import collections, glob, json, random, shutil, sys, time
from pathlib import Path
sys.path.insert(0, '/tmp/sbom_fix')
from sbom_recovery.ondemand import OnDemandMethodVerifier, advisory_affects_version
split, online = sys.argv[1], (sys.argv[2:] or ['online'])[0] == 'online'
L = set(json.load(open('/home/phucht/project/recovery_sbom2/pilot/results/exploit_labels_lock.json'))['test_cves'])
rows = [r for f in sorted(glob.glob(f'/tmp/sbom_fix_data/f06/match_{split}_*.json')) for r in json.load(open(f))]
err = [r for r in rows if 'err' in r]; rows = [r for r in rows if 'err' not in r]
V = OnDemandMethodVerifier(cache_dir=Path('/tmp/sbom_fix_data/f06/cache' if online else '/tmp/sbom_fix_data/f06/nocache'), osv_zip=Path('/tmp/sbom_audit/osv/all.zip'), online=online)
V.catalog.online = False
memo = {}; raw = V.catalog.get_advisories_for_ga
V.catalog.get_advisories_for_ga = lambda ga: memo.setdefault(ga, raw(ga)) if ga in memo else memo.setdefault(ga, raw(ga))
name = lambda a: next((x for x in a.get('aliases') or [] if x.startswith('CVE-')), a['id'])
t0 = time.time()
for r in rows:
    A = [a for a in V.catalog.get_advisories_for_ga(r['ga']) if not a.get('withdrawn') and name(a) not in L]
    real = {name(a) for a in A if advisory_affects_version(a, r['ga'], r['v'])}
    hits = [h for h in V.advisories_to_check(r['ga'], r['cand'], tuple(r['bounds']))[0] if h[0] not in L] if r['found'] else []
    r |= dict(real=sorted(real), lib=len({name(a) for a in A}) if r['found'] else 0,
              old=[h[0] for h in hits if h[2] == 'version'], new=[h[0] for h in hits if h[2] != 'library'], all=[h[0] for h in hits])
def ci(f, B=1000):
    by = collections.defaultdict(list); [by[r['ga']].append(r) for r in rows]; k = sorted(by); rnd = random.Random(1); v = []
    for _ in range(B):
        s = [x for _ in k for x in by[rnd.choice(k)]]; d = sum(len(r['real']) for r in s)
        if d: v.append(sum(map(f, s)) / d)
    v.sort(); return f'[{100*v[int(.025*len(v))]:.1f}-{100*v[int(.975*len(v))]:.1f}]'
T = sum(len(r['real']) for r in rows); F = sum(r['found'] for r in rows)
print(f'{split} {"online" if online else "offline"}: {len(rows)} JARs, {len({r["ga"] for r in rows})} libraries, errors {len(err)}, library found {F} ({100*F/len(rows):.1f}%), real CVEs {T}, {time.time()-t0:.0f}s')
for lab, hit, size in (('matched versions only (before)', lambda r: len(set(r['old']) & set(r['real'])), lambda r: len(r['old'])),
                       ('between the neighbours (after)', lambda r: len(set(r['new']) & set(r['real'])), lambda r: len(r['new'])),
                       ('every CVE of the library', lambda r: len(set(r['all']) & set(r['real'])), lambda r: len(r['all']))):
    h, s = sum(map(hit, rows)), sum(map(size, rows))
    print(f'  {lab:32} recall {h}/{T}={100*h/T:.1f}% {ci(hit)}  precision {h}/{s}={100*h/max(1,s):.1f}%  CVEs per JAR {s/len(rows):.1f}, max {max(map(size, rows))}, JARs over 15: {sum(size(r)>15 for r in rows)}')
a = [r for r in rows if r['real']]
for lab, k in (('matched versions', 'old'), ('neighbours', 'new'), ('library', 'all')):
    print(f'  {lab}: JARs with a real CVE {len(a)}, missing at least one {sum(not set(r["real"]) <= set(r[k]) for r in a)}, recognised but empty list {sum(r["found"] and not r[k] for r in a)}')
for cap in (15, 25, 40, 60, 100):
    h = sum(len(set(r['all'][:cap]) & set(r['real'])) for r in rows); print(f'  real CVEs actually checked with a limit of {cap} per JAR: {h}/{T}={100*h/T:.1f}%, JARs cut: {sum(len(r["all"])>cap for r in rows)}')
miss = [(r['ga'], r['v'], r['cand'], r['bounds'], round(r['cont'], 2), sorted(set(r['real']) - set(r['all']))[:4]) for r in a if r['found'] and not set(r['real']) <= set(r['all'])]
print('  recognised, still missing:', len(miss)); [print('   ', m) for m in miss[:12]]
json.dump(rows, open(f'/tmp/sbom_fix_data/f06/lookup_{split}_{"on" if online else "off"}.json', 'w'))

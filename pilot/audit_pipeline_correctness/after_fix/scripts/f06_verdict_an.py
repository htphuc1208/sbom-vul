import glob, json, collections
D = [json.load(open(f)) for f in sorted(glob.glob('/tmp/sbom_fix_data/f06/verdict_*.json'))]; R = [r for d in D for r in d['rows']]
print('verdicts', len(R), 'errors', sum(len(d['err']) for d in D), 'libraries', len({r['ga'] for r in R}), 'JARs', len({(r['ga'], r['v']) for r in R}))
S = lambda s: 'affected' if s == 'affected' else 'cleared' if s != 'in_triage' else 'review'
for sp in ('dev', 'new', 'all'):
    X = [r for r in R if sp in ('all', r['split'])]
    print('##', sp)
    for t in ('version', 'neighbours', 'library'):
        for real in (True, False):
            Y = [r for r in X if r['tier'] == t and r['real'] == real]; c = collections.Counter(S(r['state']) for r in Y)
            print(f"  found by {t:10} | version really {'affected    ' if real else 'not affected'} {len(Y):4} -> affected {c['affected']:3}  cleared {c['cleared']:3}  review {c['review']:3}")
print('\nfalse alarms:'); [print('  ', r['split'], r['tier'], r['ga'], r['v'], 'matched', r['cand'][:2], r['cve'], r['rule'], r['etier'], r['votes']) for r in R if not r['real'] and r['state'] == 'affected']
print('\nwrongly cleared:'); [print('  ', r['split'], r['tier'], r['ga'], r['v'], 'matched', r['cand'][:2], r['cve'], r['rule'], r['votes']) for r in R if r['real'] and S(r['state']) == 'cleared']

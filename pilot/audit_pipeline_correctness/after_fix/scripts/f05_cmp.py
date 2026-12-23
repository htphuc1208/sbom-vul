import json,glob,collections,sys
S={'not_affected','resolved_with_pedigree'}; g=lambda s:'safe' if s in S else 'review' if s=='in_triage' else s
def L(d,w): return {(r['cve'],r['ga'],r['ver'],r['jar']):r for f in sorted(glob.glob(f'out/{d}/{w}_*.json')) for r in json.load(open(f))}
for w in sys.argv[3:]:
    a,b=L(sys.argv[1],w),L(sys.argv[2],w); print(w,len(a),len(b),'same cases',a.keys()==b.keys()); ks=a.keys()&b.keys()
    for n,x in(('before',a),('after',b)): print('  ',n,sorted(collections.Counter((x[k]['label'],g(x[k]['state'])) for k in ks if x[k]['role']!='disputed').items()))
    print('   signature status changed',collections.Counter((a[k]['status'],b[k]['status']) for k in ks if bool(a[k]['rel'])!=bool(b[k]['rel'])))
    for k in sorted(ks):
        if g(a[k]['state'])!=g(b[k]['state']): print('    ',k[0],k[1].split(':')[1],k[2],a[k]['label'],a[k]['role'],'|',a[k]['rule'],'->',b[k]['rule'],'|',b[k]['detail'][-130:])

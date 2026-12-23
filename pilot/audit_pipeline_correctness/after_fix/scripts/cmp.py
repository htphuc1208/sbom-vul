import json,glob,collections,sys
def L(d): return {(w,r['cve'],r['ga'],r['ver'],r['jar']):r for w in('dev','rh') for f in sorted(glob.glob(f'out/{d}/{w}_*.json')) for r in json.load(open(f))}
a,b=L(sys.argv[1]),L(sys.argv[2]); assert a.keys()==b.keys(); S={'not_affected','resolved_with_pedigree'}
print(len(a),'cases; changed:',sum(a[k]['state']!=b[k]['state'] for k in a), collections.Counter((k[0],a[k]['state'],b[k]['state']) for k in a if a[k]['state']!=b[k]['state']))
for k in a:
    if a[k]['state']!=b[k]['state'] or (a[k]['rule']!=b[k]['rule'] and b[k]['state'] in S): print('  ',k[0],k[1],k[2].split(':')[1],k[3],a[k]['label'],a[k]['role'],a[k]['rel'],a[k]['rule'],'->',b[k]['rule'],'|',b[k]['detail'][:260])
for w in('dev','rh'):
    for n,x in(('before',a),('after',b)):
        c=collections.Counter((r['label'],'safe' if r['state'] in S else 'affected' if r['state']=='affected' else 'review' if r['state']=='in_triage' else r['state']) for k,r in x.items() if k[0]==w and r['role']!='disputed'); print(w,n,sorted(c.items()))

import json,glob,collections
r=[x for f in glob.glob('/tmp/sbom_audit/d7_[0-9].json') for x in json.load(open(f))]; S={'not_affected','resolved_with_pedigree'}
a=lambda s:'safe' if s in S else 'vulnerable' if s=='affected' else 'review'
print('cases',len(r))
for k in('true','unknown','wrong'): print('version',k,sorted(collections.Counter((x['label'],a(x[k])) for x in r).items()))
for x in r:
    if len({a(x[k]) for k in('true','unknown','wrong')})>1: print(' ',x['cve'],x['ga'],x['ver'],x['label'],[(k,a(x[k]),x[k+'_rule']) for k in('true','unknown','wrong')])

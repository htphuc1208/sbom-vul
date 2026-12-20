import collections,csv
from pathlib import Path
p=Path('pilot/results')
def data(name):
 return list(csv.DictReader((p/f'direct_audit_{name}.csv').open()))
com=data('components');com={ (r['tag'],r['ga']):r for r in com if r['tag'][0]=='j'}
for t in ['syft','trivy','osv']:
 print(t,collections.Counter(r[t] for r in com.values()),'miss jars',len({r['tag'] for r in com.values() if r[t]=='absent'}))
 print('metadata',collections.Counter((bool(r.get('pom_properties_versions')),r[t]) for r in com.values()))
print('all miss',sum(all(r[t]=='absent' for t in ['syft','trivy','osv']) for r in com.values()),len({r['tag'] for r in com.values() if all(r[t]=='absent' for t in ['syft','trivy','osv'])}))
bp=data('backports');src={r['case'] for r in data('source_patches') if r['changed_classes_in_patch']}
for label,rows in [('all',bp[:34]),('source',[x for x in bp if x['case'] in src])]:
 print(label,len(rows))
 for t in ['trivy','grype','osv','distro']:
  print(t,collections.Counter((x[t+'_pre'],x[t+'_post']) for x in rows),'identity_post',sum(any(a.split('@')[0]==x['ga'] for a in x.get(t+'_post_match','').split('|')) for x in rows))
for x in bp[34:]:print(x['case'],[(t,x[t+'_pre'],x[t+'_post']) for t in ['trivy','osv','grype','distro']])
print('controls',[(x['ga'],x['syft'],x['trivy'],x['osv']) for x in data('components') if x['tag'].startswith('c')])

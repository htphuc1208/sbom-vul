"""List local release JARs named group__artifact__version.jar -> /tmp/sbom_audit/jars.json"""
from pathlib import Path; import collections,json
R=Path('/home/phucht/project/recovery_sbom2/pilot/work'); J=collections.defaultdict(dict)
for p in list(R.glob('*/jars/*.jar'))+list(R.glob('*/*/jars/*.jar'))+list(R.glob('*/*/*/jars/*.jar')):
    x=p.name[:-4].split('__')
    if len(x)==3 and 'redhat' not in x[2]: J[x[0]+':'+x[1]].setdefault(x[2],str(p))
json.dump(J,open('/tmp/sbom_audit/jars.json','w')); print('libraries',len(J),'JARs',sum(map(len,J.values())))

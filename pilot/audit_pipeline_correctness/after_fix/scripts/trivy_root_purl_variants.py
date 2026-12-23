"""Which part of the S1r files makes Trivy drop the alert? Four Trivy runs at a time."""
import json,subprocess,copy
from concurrent.futures import ThreadPoolExecutor
RT='/home/phucht/project/recovery_sbom2/.studio-data/runtime/'; D='/tmp/sbom_fix_data/fx/d5/S1r/out/'
S=json.load(open(D+'bom.cdx.json')); O=json.load(open(D+'bom.openvex.json')); T='pkg:maven/org.apache.commons/commons-text@1.9'; IO='pkg:maven/commons-io/commons-io@2.11.0'
def run(name,s,o):
    json.dump(s,open(name+'.s.json','w')); a=[]
    if o is not None: json.dump(o,open(name+'.o.json','w')); a=['--vex',name+'.o.json']
    q=subprocess.run([RT+'trivy','sbom','--cache-dir','/tmp/sbom_audit/sc/trivy','--skip-db-update','--skip-java-db-update','--offline-scan','--format','json','--quiet','--show-suppressed',*a,name+'.s.json'],capture_output=True,text=True)
    if q.returncode: return name,q.stderr[-200:]
    return name,[(r.get('Target'),[v['VulnerabilityID'] for v in r.get('Vulnerabilities') or []],[(m['Status']) for m in r.get('ExperimentalModifiedFindings') or []]) for r in json.loads(q.stdout).get('Results') or []]
def ov(f):
    o=copy.deepcopy(O); f(o); return o
def sb(f):
    s=copy.deepcopy(S); f(s); return s
def other_id(o): o['statements'][0]['vulnerability']['name']='CVE-1999-0001'
def only_text(o): o['statements'][0]['products']=[{"@id":T}]
def under(o): o['statements'][0]['status']='under_investigation'
def nopurlroot(s): s['metadata']['component'].pop('purl')
def approot(s): s['metadata']['component']={"type":"application","bom-ref":"root","name":"app"}; s['dependencies'][0]['ref']='root'
def no_io(s): s['components']=[c for c in s['components'] if c['purl']==T]; s['dependencies']=[{"ref":s['metadata']['component']['bom-ref'],"dependsOn":[T]},{"ref":T,"dependsOn":[]}]
def io_last(s): s['components'].reverse(); s['dependencies'][0]['dependsOn'].reverse()
def novulns(s): s.pop('vulnerabilities')

def io_vuln_none(s): s['vulnerabilities']=[]
base=[('ours',S,O),('empty',S,ov(lambda o:o.update(statements=[]))),('root-no-purl',sb(nopurlroot),O),('root-app',sb(approot),O),('io-last',sb(io_last),O),('no-embedded-vulns',sb(novulns),O),('root-no-purl-novulns',sb(lambda s:(nopurlroot(s),novulns(s))),O)]
import collections; tally=collections.defaultdict(collections.Counter)
jobs=[(f'{n}~{k}',a,b) for k in range(8) for n,a,b in base]
with ThreadPoolExecutor(5) as ex:
    for n,r in ex.map(lambda j:run(*j),jobs): tally[n.split('~')[0]]['kept' if 'CVE-2022-42889' in str(r) and r[0][1] and 'CVE-2022-42889' in r[0][1] else 'HIDDEN']+=1
for n,c in tally.items(): print(n,dict(c))

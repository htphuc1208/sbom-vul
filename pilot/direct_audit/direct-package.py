from pathlib import Path
import hashlib,csv,json,collections,subprocess,zipfile,shutil
root=Path.cwd();base=root/'pilot/work/direct_audit';w=base/'latest';out=root/'pilot/results'
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
versions={'syft':'1.58.0','grype':'0.124.0','trivy':'0.77.0','osv-scanner':'2.8.0'}
meta={'date':'2026-12-20','binaries':{t:{'version':v,'sha256':digest(w/t)} for t,v in versions.items()},'db':{'trivy':json.loads((w/'trivy-cache/db/metadata.json').read_text()),'trivy_java':json.loads((w/'trivy-cache/java-db/metadata.json').read_text()),'grype':json.loads(next((w/'grype-cache').rglob('import.json')).read_text()),'osv_maven':{'sha256':digest(w/'osv/osv-scalibr/Maven/all.zip'),'http_headers':(w/'osv-headers.txt').read_text().splitlines()}}}
manifest=json.loads((w/'inputs.json').read_text())
status=list(csv.DictReader((out/'direct_audit_inventory.csv').open()))
for t in ['grype','trivy','osv','syft']:assert set(e[t+'_status'] for e in status)=={'ok'},t
meta['docker_images']=sorted({'debian:bookworm-slim','ubuntu:jammy'});meta['inputs']=len(manifest);meta['distinct_sha256']=len(set(e['sha256'] for e in manifest));meta['original_study3_overlap']=246
groups=collections.defaultdict(set)
for e in manifest:
 for t in ['syft','trivy','osv']:groups[t].add(e['batch'])
for e in json.loads((w/'grype-inputs.json').read_text()):groups['grype'].add(e['batch'])
for t in ('combined','distro'):groups[t].update(p.name.split('.')[0] for p in (w/'raw').glob('*.'+t+'.status'))
meta['invocations']={t:len(g) for t,g in groups.items()}
(out/'direct_audit_run.json').write_text(json.dumps(meta,indent=2)+'\n')
with zipfile.ZipFile(base/'evidence.zip','w',compression=zipfile.ZIP_DEFLATED,compresslevel=2) as archive:
 def include(path):archive.write(path,path.relative_to(root))
 for t,gg in groups.items():
  for group in sorted(gg):
   for ext in ['.json.gz','.status','.log']:include(w/'raw'/f'{group}.{t}{ext}')
 for p in list(w.glob('*checksums.txt'))+list(w.glob('*SHA256SUMS'))+[w/'inputs.json',w/'grype-inputs.json',w/'osv-headers.txt']+list((base/'poms').glob('*.pom'))+list((base/'source').glob('*.url'))+list(out.glob('direct_audit_*'))+list(out.glob('redhat_*')):include(p)
 rh=root/'pilot/work/redhat'
 for q in sorted((rh/'scan').rglob('raw/*'))+sorted((rh/'patches').glob('*.patch'))+[x for x in sorted((rh/'scan').glob('*/inputs.json'))]:include(q)
 for d in ['owned','docker']:
  for q in sorted((base/d/'raw').glob('*')):include(q)
 for q in sorted((root/'pilot/direct_audit').glob('*.py')):include(q)

import subprocess,hashlib,tarfile,shutil,os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
w=Path('pilot/work/direct_audit/latest');w.mkdir(exist_ok=True)
def grab(job):
 repo,v,name,suffix=job;base=f'https://github.com/{repo}/releases/download/v{v}/';f=name+('_'+v+suffix if name!='osv-scanner' else suffix);ck=name+('_'+v+'_checksums.txt' if name!='osv-scanner' else '_SHA256SUMS')
 for n in [ck,f]:subprocess.run(['curl','--retry','2','--max-time','160','-fsSL',base+n,'-o',w/n],check=True)
 expected=[l.split()[0] for l in (w/ck).read_text().splitlines() if l.split()[-1].lstrip('*')==f][0];assert hashlib.sha256((w/f).read_bytes()).hexdigest()==expected
 if f.endswith('.gz'):
  with tarfile.open(w/f) as t:(w/name).write_bytes(t.extractfile(name).read())
 else:shutil.copyfile(w/f,w/name)
 (w/name).chmod(0o755);print(name,expected,flush=True)
with ThreadPoolExecutor(4) as ex:list(ex.map(grab,[('anchore/syft','1.58.0','syft','_linux_amd64.tar.gz'),('anchore/grype','0.124.0','grype','_linux_amd64.tar.gz'),('aquasecurity/trivy','0.77.0','trivy','_Linux-64bit.tar.gz'),('google/osv-scanner','2.8.0','osv-scanner','_linux_amd64')]))

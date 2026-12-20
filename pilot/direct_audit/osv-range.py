import urllib.request,concurrent.futures,hashlib,os
from pathlib import Path
url='https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64';w=Path('pilot/work/direct_audit/latest');size=62714016
def get(i):
 start=i*4_000_000;end=min(size,start+4_000_000)-1
 r=urllib.request.urlopen(urllib.request.Request(url+'?segment='+str(i),headers={'Range':f'bytes={start}-{end}'}),timeout=45);data=r.read();assert len(data)==end-start+1;return data
with concurrent.futures.ThreadPoolExecutor(8) as ex:data=b''.join(ex.map(get,range((size+3999999)//4000000)))
assert hashlib.sha256(data).hexdigest() in (w/'osv-scanner_SHA256SUMS').read_text()
p=w/'osv-scanner.part';p.write_bytes(data);p.chmod(0o755);os.replace(p,w/'osv-scanner')

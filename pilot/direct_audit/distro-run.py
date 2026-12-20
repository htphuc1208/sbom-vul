import csv,json,gzip,subprocess,os,hashlib
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
root=Path.cwd();W=root/'pilot/work/direct_audit';R=root/'.studio-data/runtime';rows=list(csv.DictReader(open('pilot/results/census_s2_debian_auto.csv')))
jobs=[]
for i,r in enumerate(rows):
 for side in ['pre','post']:
  v=r[side+'_deb_ver'].split(':')[-1];p=list((root/'pilot/work/census_s2/debs').glob(f"{r['binary_pkg']}_{v}_*.deb"));assert len(p)==1,(r,p)
  jobs.append((f'd{i:02}{side}',p[0],'debian',r['release'],{'bullseye':'11','bookworm':'12','trixie':'13'}[r['release']]))
for side,v in [('pre','9.0.58-1'),('post','9.0.58-1ubuntu0.2')]:
 jobs.append(('u-tomcat-'+side,W/'ubuntu'/f'libtomcat9-java_{v}_all.deb','ubuntu','jammy','22.04'))
jobs.append(('u-logback-post',W/'ubuntu/liblogback-java_1.2.11-5_all.deb','ubuntu','noble','24.04'))
def run(j):
 tag,deb,osid,code,ver=j; d=W/'roots'/tag;o=W/'raw'/f'{tag}.distro';d.mkdir(parents=True,exist_ok=True)
 subprocess.run(['dpkg-deb','-x',deb,d],check=True)
 etc=d/'etc';etc.mkdir(exist_ok=True);(etc/'os-release').write_text(f'ID={osid}\nVERSION_ID="{ver}"\nVERSION_CODENAME={code}\nPRETTY_NAME="{osid} {ver}"\n')
 if osid=="debian":(etc/"debian_version").write_text(ver+".0\n")
 else:(etc/"lsb-release").write_text(f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={ver}\nDISTRIB_CODENAME={code}\n")
 ctrl=subprocess.check_output(['dpkg-deb','-f',deb]);db=d/'var/lib/dpkg';db.mkdir(exist_ok=True,parents=True);(db/'status').write_bytes(ctrl.rstrip()+b'\nStatus: install ok installed\n\n')
 args=[R/'trivy','rootfs','--skip-version-check','--cache-dir',W/'trivy-cache','--skip-db-update','--skip-java-db-update','--offline-scan','--pkg-types','os','--scanners','vuln','--format','json',d]
 r=subprocess.run(args,capture_output=True,timeout=120,env=dict(os.environ,GOMAXPROCS='2'));gzip.open(str(o)+'.json.gz','wb').write(r.stdout);Path(str(o)+'.log').write_bytes(r.stderr);Path(str(o)+'.status').write_text(json.dumps(dict(rc=r.returncode,deb=str(deb.relative_to(root)),sha256=hashlib.sha256(deb.read_bytes()).hexdigest(),args=list(map(str,args)))))
with ThreadPoolExecutor(2) as pool:list(pool.map(run,jobs))

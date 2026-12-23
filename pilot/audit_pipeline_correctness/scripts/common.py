"""Shared helpers. Imports the SNAPSHOT of the code, never the live tree."""
import sys, subprocess, zipfile, tempfile, shutil
from pathlib import Path
SNAP='/tmp/sbom_audit/snap'; sys.path.insert(0,SNAP)
JAVAC='/home/phucht/project/sbom/experiments/osgi-edge-recovery/.work/jdk/jdk-17.0.20.1+1/bin/javac'
import sbom_recovery; assert sbom_recovery.__file__.startswith(SNAP), sbom_recovery.__file__
def compile_(src:dict, out:Path, *flags):
    out.mkdir(parents=True,exist_ok=True); s=out/'src'; c=out/'cls'; shutil.rmtree(s,True); shutil.rmtree(c,True); s.mkdir(); c.mkdir()
    fs=[]
    for n,t in src.items():
        p=s/(n+'.java'); p.parent.mkdir(parents=True,exist_ok=True); p.write_text(t); fs.append(str(p))
    r=subprocess.run([JAVAC,'-nowarn','-d',str(c),*(flags or ('-g','--release','8')),*fs],capture_output=True,text=True)
    if r.returncode: raise SystemExit(r.stderr)
    return c
def jar(cls:Path, path:Path, only=None, rename=None, extra=None):
    path.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\n')
        for f in sorted(cls.rglob('*.class')):
            n=str(f.relative_to(cls))
            if only and not only(n): continue
            z.writestr(n,f.read_bytes())
        for k,v in (extra or {}).items(): z.writestr(k,v)
    return path

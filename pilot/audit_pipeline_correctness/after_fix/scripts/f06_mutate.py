"""Break one rule at a time in a copy of the engine; the new tests must notice."""
import shutil, subprocess, sys; from pathlib import Path
SRC=Path('/tmp/sbom_fix'); W=Path('/tmp/sbom_fix_data/mut'); PY='/home/phucht/project/recovery_sbom2/.studio-venv/bin/python'
M=[('none','cli.py','',''),
('only matched versions looked up','ondemand.py','            elif bounds is None:\n                continue','            elif True:\n                continue'),
('neighbours exclude the rest','ondemand.py','                found_by = "library"\n            if cve','                continue\n            if cve'),
('withdrawn advisories kept','ondemand.py','if not a.get("withdrawn")]\n        entries','if True]\n        entries'),
('neighbours counted as inside','ondemand.py','key > _ver_sort_key(after)','key >= _ver_sort_key(after)'),
('ranges ignored offline','ondemand.py','not published and not entry.get("versions") and _affects','False and _affects'),
('similar code clears','ondemand.py','(found_by != "version" and ev.state in CLEARED_STATES) or ','False or '),
('similar code accuses far away','ondemand.py','or (found_by == "library" and ev.state == "affected")','or False'),
('identical code not enough','ondemand.py','weak = ev.evidence_tier != "EXACT_HASH"','weak = True'),
('reopened: far release ignored','ondemand.py','                versions = []  # none','                pass  # none'),
('reopened: only matched versions','ondemand.py','versions = likely_versions or candidate_versions','versions = candidate_versions'),
('no order across the JAR','cli.py','            lookups.sort(key=lambda row: ("version", "neighbours", "library").index(row[3]))\n','            lookups.reverse()\n'),
('stated version ignored','cli.py','None if versions else comp.version_bounds','comp.version_bounds'),
('far CVE shown as alert','cli.py','if found_by == "library" and ev.state != "affected":','if False:'),
('far proven flaw hidden','cli.py','if found_by == "library" and ev.state != "affected":','if found_by == "library":'),
('undecided far CVE forgotten','cli.py','*(ev for ev in unlikely_vex if ev.state == "in_triage"),',''),
('bounds by text order','matcher.py','    return max(older, key=version_key, default=""), min(newer, key=version_key, default="")','    return max(older, default=""), min(newer, default="")')]
for name,f,a,b in M:
    shutil.rmtree(W,True); shutil.copytree(SRC,W,ignore=shutil.ignore_patterns('.git','__pycache__','pilot','docs','*.pdf','.studio-data')); p=W/'sbom_recovery'/f; s=p.read_text(); assert not a or s.count(a)==1,(name,s.count(a))
    if a: p.write_text(s.replace(a,b))
    r=subprocess.run([PY,'-B','-m','unittest','studio.tests.test_cve_lookup'],cwd=W,capture_output=True,text=True); print(f"{name:36} {'PASS' if r.returncode==0 else 'caught by '+', '.join(sorted({l.split()[1] for l in r.stderr.splitlines() if l.startswith(('FAIL:','ERROR:'))}))}")

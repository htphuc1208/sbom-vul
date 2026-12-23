"""Verdict step of pilot/eval_e2e.py on the target CVE of each query. usage: e2e_verdicts.py ENGINE_DIR DATASET OUT. Writes only OUT."""
import os,sys,json,collections
from pathlib import Path
eng,ds,outp=sys.argv[1:4]; sh,n=(int(x) for x in (sys.argv[4:6] or (0,1))); R=Path('/home/phucht/project/recovery_sbom2')
sys.path.insert(0,eng); import sbom_recovery; assert sbom_recovery.__file__.startswith(eng)
sys.path.insert(1,str(R)); import importlib.util
spec=importlib.util.spec_from_file_location('eval_e2e',R/'pilot/eval_e2e.py'); m=importlib.util.module_from_spec(spec); sys.modules['eval_e2e']=m; spec.loader.exec_module(m)
import sbom_recovery.method_evidence as me; assert me.__file__.startswith(eng)
m.NORM_CACHE_DIR=Path('/tmp/sbom_fix_data/norm_cache')   # a linked copy, so a missing entry is not written into the project
L=set(json.load(open(R/'pilot/results/exploit_labels_lock.json'))['test_cves'])
m.ReferenceIndex=lambda entries: None   # library matching is not part of this check
norm=m.load_or_compute_norm; m.load_or_compute_norm=lambda *a:(set(),)*8   # only the index needs the references' hashes
build,F=m.build_signature_form,Path('/tmp/sbom_fix_data/forms_'+ds); F.mkdir(exist_ok=True)
def once(**k):
    """Both engines build signatures with the same code, so each is built once and read from a file afterwards."""
    p=F/(k['cve']+'.json')
    if ds=='heldout' or outp=='forms' and k['cve']==sys.argv[6]:
        f=build(**k); p.write_text(json.dumps(f.to_dict())); return f
    return me.MethodSignatureForm.from_dict(json.loads(p.read_text())) if p.is_file() else me.MethodSignatureForm(cve=k['cve'],osv_id='',ga=k['ga'],touched_methods=[],forms={})
if ds=='real': m.build_signature_form=once
d={'heldout':m.load_heldout_dataset,'real':m.load_real_corpus_dataset,'blind_v5':m.load_blind_v5_dataset}[ds](profile='norm')
if outp=='forms': sys.exit(print('built',sys.argv[6]))
m.load_or_compute_norm=norm
prov=d['forms_provider']; out=[]; locked=0
for q in d['queries'][sh::n]:
    if q['target_cve'] in L: locked+=1; continue
    j=q['jar']; raw=m.read_tsv(q['tsv'])[0] if q['tsv'].is_file() else set()
    unq,info,_,names,obf,*_=m.load_or_compute_norm(j,q['sha256'])
    v=q.get('truth_source_version') or ''; kw=dict(version_confirmed=True,installed_versions=[v]) if os.environ.get('CONFIRMED') else {}
    for f in prov.forms_by_ga.get(q['target_ga'],[]):
        if f.cve!=q['target_cve']: continue
        ev=prov.evaluate_form(j,f,declared_affected=True,class_hashes=raw or unq,norm_class_hashes=unq,allow_class_absence_clear=True,jar_obfuscated=obf,**kw)
        out.append(dict(id=q['id'],split=q['split'],ver=v,cve=f.cve,ga=f.ga,actual=q['actual_vulnerable'],state=ev.state,rule=ev.rule,detail=ev.detail[:300]))
json.dump(out,open(outp,'w')); print(ds,'queries',len(d['queries']),'locked CVEs skipped',locked,'verdicts',len(out),dict(collections.Counter(o['state'] for o in out)))

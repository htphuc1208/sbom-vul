"""Studio export: uploaded SBOM with two versions of a library + a component of another ecosystem; scan annotation leak; OpenVEX rules."""
from common import *
import json
from studio import domain
from sbom_recovery.scanners import ScannerFinding,_apply_triage_annotation,_vex_state_map
from sbom_recovery.emitter import emit_bundle
from sbom_recovery.matcher import RecoveredComponent
from sbom_recovery.method_evidence import VexEvidence
c=lambda p,g,n,v:{'type':'library','bom-ref':p,'group':g,'name':n,'version':v,'purl':p}
doc={'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'serialNumber':'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79','metadata':{'component':{'type':'application','bom-ref':'root','name':'app','version':'1'}},'components':[
 c('pkg:maven/org.apache.commons/commons-text@1.11.0','org.apache.commons','commons-text','1.11.0'),c('pkg:maven/org.apache.commons/commons-text@1.9','org.apache.commons','commons-text','1.9'),
 c('pkg:maven/com.google.code.gson/gson@2.8.8','com.google.code.gson','gson','2.8.8'),c('pkg:npm/lodash@4.17.15','','lodash','4.17.15'),c('pkg:maven/org.yaml/snakeyaml@1.26?classifier=android','org.yaml','snakeyaml','1.26')],'dependencies':[]}
b=domain.build_enriched_bundle(doc,[],{},artifact_name='app')
print('uploaded',[x['purl'] for x in doc['components']]); print('exported',[x['purl'] for x in b['sbom']['components']])
f=lambda ga,v,cve:ScannerFinding('trivy',cve,[cve],ga,v,'','HIGH','affected')
fs=[f('a:one','1','CVE-1'),f('b:two','2','CVE-1')]
_apply_triage_annotation(fs,_vex_state_map([{'cve':'CVE-1','ga':'a:one','state':'in_triage','detail':'x'}])); print('annotation',[(x.component_ga,x.status) for x in fs],'(VEX was about a:one only)')
rc=RecoveredComponent(group='g',artifact='a',ga='g:a',candidate_versions=['10.0','9.0'],matched_classes=9,reference_classes=9,containment=1.0,affinity=1.0,certain_in_db=False,sources=['bytecode'])
e=emit_bundle(artifact_name='x',outer=None,components=[rc],vex_items=[VexEvidence(cve='CVE-1',osv_id='CVE-1',ga='g:a',state='affected',detail='d')],policy='P4_representative_vex')
s=e['openvex']['statements'][0]; print('openvex affected statement keys',sorted(s),'-> action_statement present:', 'action_statement' in s)
print('SBOM component',json.dumps(e['sbom']['components'][0])[:700])

"""Recompute every number quoted in docs/kiem_chung_scanner_2026-12-20.md from the result CSVs."""
import csv,json,zipfile,collections
from pathlib import Path
R=Path('pilot/results');L=Path('pilot/work/direct_audit/latest')
rd=lambda n:list(csv.DictReader(open(R/f'direct_audit_{n}.csv')))
man={e['tag']:e for e in json.load(open(L/'inputs.json'))}
out={}
emb=[r for r in rd('embedded_broad') if r['first_party']=='False']
def meta_any(r):
 rg,ra=r['embedded_ga'].split(':')
 with zipfile.ZipFile(man[r['tag']]['source']) as z:
  return any(n.startswith('META-INF/maven/') and n.endswith('/pom.properties') and (n.split('/')[3]==ra or n.split('/')[2]==rg) for n in z.namelist())
exact=[r for r in emb if r['pom_props_exact']]
other=[r for r in emb if not r['pom_props_exact'] and r['syft']!='absent' and meta_any(r)]
none=[r for r in emb if r not in exact and r not in other]
jars=lambda rs:len({r['tag'] for r in rs})
T=['syft','trivy','osv']
out['embedded']=dict(uber_jars=len([t for t in man if t.startswith('j')]),third_party=len(emb),jars=jars(emb),
 exact_meta=dict(n=len(exact),jars=jars(exact),**{t:sum(r[t]=='exact' for r in exact) for t in T}),
 other_name_meta=dict(n=len(other),jars=jars(other),**{t:sum(r[t]!='absent' for r in other) for t in T}),
 no_meta=dict(n=len(none),jars=jars(none),relocated=sum(r['relocated']=='True' for r in none),reported_exact={t:sum(r[t]=='exact' for r in none) for t in T},reported_nothing_in_family={t:sum(r[t]=='absent' for r in none) for t in T},
  ga_with_osv_advisory=sum(r['ga_in_osv']=='True' for r in none),jars_with_osv_ga=jars([r for r in none if r['ga_in_osv']=='True']),distinct_ga=len({r['embedded_ga'] for r in none}),outer_groups=len({r['outer'].split(':')[0] for r in none}),
  top5_jar_share=sum(v for k,v in collections.Counter(r['tag'] for r in none).most_common(5))),
 tool_disagreement=sum(len({r[t] for t in T})>1 for r in emb))
c=rd('components');cj=list({(r['tag'],r['ga']):r for r in c if r['tag'][0]=='j'}.values())  # one row per JAR-library pair
out['five_family_probe']=dict(pairs=len(cj),jars=jars(cj),with_props=sum(bool(r['pom_properties_versions']) for r in cj),with_props_detected=sum(bool(r['pom_properties_versions']) and all(r[t]=='exact' for t in T) for r in cj),
 no_props=sum(not r['pom_properties_versions'] for r in cj),no_props_missed_by_all=sum(not r['pom_properties_versions'] and all(r[t]=='absent' for t in T) for r in cj),no_props_jars=jars([r for r in cj if not r['pom_properties_versions']]))
out['netty']=rd('netty')
bp=rd('backports');d=bp[:34];src={r['case'] for r in rd('source_patches') if r['changed_classes_in_patch']};ds=[x for x in d if x['case'] in src]
ow={r['case']:r for r in rd('owned_rootfs')}
def jar(rows,t):return dict(pre=sum(x[t+'_pre']=='alert' for x in rows),post=sum(x[t+'_post']=='alert' for x in rows),post_given_pre=f"{sum(x[t+'_pre']=='alert' and x[t+'_post']=='alert' for x in rows)}/{sum(x[t+'_pre']=='alert' for x in rows)}")
def own(rows,t):return dict(pre=sum(ow[x['case']][f'owned_{t}_pre']=='alert' for x in rows),post=sum(ow[x['case']][f'owned_{t}_post']=='alert' for x in rows))
out['backport']=dict(pairs=len(d),src_pkgs=len({x['src'] for x in d}),cves=len({x['cve'] for x in d}),class_verified=len(ds),
 jar_only={s:{t:jar(rows,t) for t in ['trivy','osv','grype']} for s,rows in [('all',d),('class_verified',ds)]},
 incomplete_rootfs_combined_trivy={s:dict(pre=sum(x['combined_pre']=='alert' for x in rows),post=sum(x['combined_post']=='alert' for x in rows)) for s,rows in [('all',d),('class_verified',ds)]},
 owned_rootfs={s:{t:own(rows,t) for t in ['trivy','grype']} for s,rows in [('all',d),('class_verified',ds)]},
 ubuntu={x['case']:{k:x[k] for k in ['trivy_pre','trivy_post','osv_pre','osv_post','grype_pre','grype_post','distro_pre','distro_post']}|{k:ow[x['case']][k] for k in ['owned_trivy_pre','owned_trivy_post','owned_grype_pre','owned_grype_post']} for x in bp[34:]},
 docker=[{k:r[k] for k in ['case','base','cve','trivy','grype','trivy_lang_jars']} for r in rd('docker_check')])
print(json.dumps(out,indent=1,ensure_ascii=False))
(R/'direct_audit_report_numbers.json').write_text(json.dumps(out,indent=1,ensure_ascii=False)+'\n')

# ---- Red Hat Maven backports (vendor-patched artifacts, JAR-only workflow) ----
import math
def wilson(k,n,z=1.96):
 if not n:return (0,0)
 p=k/n;d=1+z*z/n;c=(p+z*z/(2*n))/d;h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d;return (round(c-h,3),round(c+h,3))
fl=list(csv.DictReader(open(R/'redhat_flagged.csv')))
pairs={(r['ga'],r['redhat_version'],c) for r in fl for c in r['cves'].split('|') if c}
sc=list(csv.DictReader(open(R/'redhat_backport_scored.csv')))
mc={(r['group'],r['ga'],r['redhat_version'],r['cve']):r['method_verdict'] for r in csv.DictReader(open(R/'redhat_method_check.csv'))}
A=[r for r in sc if r['group']=='A_fixed'];B=[r for r in sc if r['group']=='B_affected']
Aj=[r for r in A if r['trivy']!='no_jar'];Ap=[r for r in A if r['verdict']=='patched']
rnd=list(csv.DictReader(open(R/'redhat_random_scored.csv')));rj=[r for r in rnd if r['trivy']!='no_jar'];rdet=[r for r in rnd if r['verdict'] in('patched','unpatched')]
alerts=lambda rs:{t:sum(r[t]=='alert' for r in rs) for t in ['trivy','grype','osv']}|{'any':sum(any(r[t]=='alert' for t in ['trivy','grype','osv']) for r in rs),'all3':sum(all(r[t]=='alert' for t in ['trivy','grype','osv']) for r in rs)}
out['redhat']=dict(
 population=dict(ga_with_redhat_builds=len({r['ga'] for r in fl}),flagged_build_advisory_pairs=len(fl),flagged_builds=len({(r['ga'],r['redhat_version']) for r in fl}),distinct_build_cve_pairs=len(pairs),cves=len({p[2] for p in pairs})),
 vendor_fixed=dict(pairs=len(A),builds=len({(r['ga'],r['redhat_version']) for r in A}),gas=len({r['ga'] for r in A}),with_jar=len(Aj),scanner_alerts_with_jar=alerts(Aj),
  verdicts=dict(collections.Counter(r['verdict'] for r in A)),patched=len(Ap),patched_method_adoption=sum(mc.get(('A_fixed',r['ga'],r['redhat_version'],r['cve']))=='adopts_upstream_fix' for r in Ap),
  patched_scanner_alerts=alerts(Ap),patched_all3_wilson=wilson(alerts(Ap)['all3'],len(Ap)),patched_gas=sorted({r['ga'] for r in Ap})),
 vendor_affected_control=dict(pairs=len(B),verdicts=dict(collections.Counter(r['verdict'] for r in B)),scanner_alerts=alerts([r for r in B if r['trivy']!='no_jar'])),
 random_sample=dict(n=len(rnd),with_jar=len(rj),scanner_alerts=alerts(rj),verdicts=dict(collections.Counter(r['verdict'] for r in rnd)),determinate=len(rdet),changed=sum(r['verdict']=='patched' for r in rdet),
  changed_share_wilson=wilson(sum(r['verdict']=='patched' for r in rdet),len(rdet)),changed_method_adoption=sum(r['method_verdict']=='adopts_upstream_fix' for r in rdet if r['verdict']=='patched')))
print(json.dumps(out['redhat'],indent=1))
(R/'direct_audit_report_numbers.json').write_text(json.dumps(out,indent=1,ensure_ascii=False)+'\n')

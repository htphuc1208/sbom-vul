from pathlib import Path
s=Path('/tmp/direct-score.py').read_text().replace("W=Path('pilot/work/direct_audit');out", "BASE=Path('pilot/work/direct_audit');W=BASE/'latest';out")
a=s.index("for batch,tags in groups.items():");b=s.index("  p=W/'raw'",a)
s=s[:a]+"""for t in ['syft','trivy','grype','osv']:
 groups=collections.defaultdict(list)
 for e in (json.loads((W/'grype-inputs.json').read_text()) if t=='grype' else manifest):groups[e['batch']].append(e['tag'])
 for batch,tags in groups.items():
"""+s[b:]
s=s.replace("(W/'controls')","(BASE/'controls')").replace("(W/'roots'/oskey", "(BASE/'roots'/oskey")
s=s.replace("  r[t+'_'+side+'_match']=", """  if t!='grype': r[t+'_'+side+'_inventory']='|'.join(sorted(packages[n,t]))
   r[t+'_'+side+'_match']=""") if False else s
s=s.replace("   r[t+'_'+side+'_match']=", "   if t!='grype':r[t+'_'+side+'_inventory']='|'.join(sorted(packages[n,t]))\n   r[t+'_'+side+'_match']=")
s += """
netty=[]
for tag in ['netty-upstream','flink-18.0','flink-19.0','flink-20.0']:
 row={'jar':meta[tag]['name'],'sha256':meta[tag]['sha256']}
 for t in ['trivy','osv','grype']:
  row[t+'_status']=states.get((tag,t),'pending')
  row[t+'_target_cve']=any(v=='CVE-2025-55163' for a,v in alerts[tag,t])
  row[t+'_any_advisory']=bool(alerts[tag,t])
 netty.append(row)
save('netty',netty)
"""
Path('/tmp/direct-final-score.py').write_text(s)
